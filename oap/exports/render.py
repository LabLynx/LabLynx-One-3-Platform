# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Record exports in the 3.0.0 formats: CSV, JSON, PDF, PDF/A, ZIP, ZIP-A and .eln.

render() takes records the caller may read and returns (bytes, file name). It is used by a record
read or list with format= (synchronous, up to SYNC_LIMIT records) and by the export queue's job.
PDF/A is PDF/A-2b with embedded fonts; ZIP-A is the ZIP with PDF/A in place of
each PDF.

A ZIP, ZIP-A or .eln is WRITTEN TO A TEMPORARY FILE, never built in memory (security code review of the 0.3.0 test
copy, F-003): render(..., to_file=True) answers an open file, the archive is written into it member by member, an
attachment is copied from the file store in CHUNK pieces, and a record's attached PDFs are read for that record only.
So what an export holds in memory is one record's PDF, not the archive. The temporary file sits in the file store's
own spool folder (the disk store's tmp/, or OAP_S3's spool), is unlinked from the moment it is made, and goes when
it is closed. The record read and the export job send it on in CHUNK pieces (api/v2/files.py, exports/jobs.py).
"""
import datetime as dt
import io
import json
import os
import re
import shutil
import tempfile
import zipfile

from .. import errors, timefmt
from ..files import store as fstore
from ..perms import engine
from ..records import evaluator
from ..records import kinds as K
from ..records import service as S
from . import eln
from ..pdf import archival as pdf
from ..pdf import texmath
from .. import csvsafe

SYNC_LIMIT = 500
# A PDF is built in memory, so its memory is bounded here (SE9; security findings 8 and 9). The records' text in one
# PDF may not pass PDF_MAX_TEXT_BYTES; building it then holds at most PDF_MEMORY_FACTOR times that (measured about 16
# times, so 20 leaves room): 16 MB of text, 320 MB at most. The attached PDFs one PDF reads in all may not pass
# PDF_ATTACHED_MAX_MB, whatever OAP_EXPORT_MAX_MB says (which still bounds ZIP and .eln, written to disk).
PDF_MAX_TEXT_BYTES = 16 * 1024 * 1024
PDF_MEMORY_FACTOR = 20
PDF_ATTACHED_MAX_MB = 128
CHUNK = 1024 * 1024
ARCHIVES = ("zip", "zipa", "eln")
FORMATS = ("csv", "json", "pdf", "pdfa", "zip", "zipa", "eln")
MIME = {"csv": "text/csv; charset=UTF-8", "json": "application/json", "pdf": "application/pdf",
        "pdfa": "application/pdf", "zip": "application/zip", "zipa": "application/zip",
        "eln": "application/vnd.eln+zip"}
CSV_COLUMNS = ("id", "date", "title", "userid", "fullname", "body", "category", "category_title", "category_color",
               "status", "status_title", "status_color", "custom_id", "elabid", "rating", "sharelink", "metadata",
               "tags")
_SLUG = re.compile(r"[^A-Za-z0-9._-]+")


def check_format(fmt):
    if fmt not in FORMATS:
        raise errors.bad("Incorrect value for format: one of %s" % ", ".join(FORMATS))


def slug(text, n=60):
    return (_SLUG.sub("-", str(text or "")).strip("-") or "untitled")[:n]


def records(tx, p, kind, ids, base_url, changelog=True, only=None):
    """The full read shape of each record, in the order given; 403/404 as a read would answer. `only` (a set of answer
    fields) reads only the parts those need (S.full_shape), for a format that prints no more (CSV). The records
    are read in one statement (S.fetch_many, fetch()'s rows), not one per record."""
    out = []
    rows = S.fetch_many(tx, p, kind, ids)
    for rid in ids:
        row = rows.get(int(rid)) if S.fits_a_table(rid) else None
        engine.readable_or_raise(p, row, errors)
        rec = S.full_shape(tx, p, kind, row, base_url, with_changelog=changelog, only=only)
        rec["_rid"] = row["rid"]
        rec["_kind"] = kind.code
        out.append(rec)
    return out


def _public(rec):
    return {k: v for k, v in rec.items() if not k.startswith("_")}


def extra_fields(rec):
    try:
        meta = json.loads(rec.get("metadata") or "null") or {}
    except ValueError:
        return {}
    ef = meta.get("extra_fields") if isinstance(meta, dict) else None
    return ef if isinstance(ef, dict) else {}


def to_csv(recs):
    extra_names = []
    for r in recs:
        for name in extra_fields(r):
            if name not in extra_names:
                extra_names.append(name)
    buf = io.StringIO()
    w = csvsafe.writer(buf, lineterminator="\n")
    w.writerow(list(CSV_COLUMNS) + extra_names)
    for r in recs:
        ef = extra_fields(r)
        row = []
        for col in CSV_COLUMNS:
            if col == "body":
                row.append(S.body_text(r.get("body")) or "")
            elif col == "tags":
                row.append(r.get("tags") or "")
            else:
                v = r.get(col)
                row.append("" if v is None else v)
        for name in extra_names:
            v = (ef.get(name) or {}).get("value") if isinstance(ef.get(name), dict) else ef.get(name)
            said = evaluator.words(ef.get(name))          # #9 R25, R77: a result with no number says so in words
            if said is not None:
                v = said
            row.append("" if v is None else (json.dumps(v) if isinstance(v, (list, dict)) else v))
        w.writerow(row)
    return ("﻿" + buf.getvalue()).encode("utf-8")


def _main_text_math(recs):
    """Each record's main text as paragraphs with its TeX drawn (pdf/texmath), or None where it has no TeX: one
    MathJax run for the whole export. A formula MathJax cannot read prints as the text it was typed as."""
    paras = [texmath.paragraphs(r.get("body")) for r in recs]
    if not any(paras):
        return paras
    width_px = (pdf.PAGE_W - 2 * pdf.MARGIN) * texmath.EM_PX / pdf.BODY
    svgs = texmath.render([texmath.formulas(p) for p in paras], width_px)
    out = []
    for p, drawn in zip(paras, svgs):
        if p is None:
            out.append(None)
            continue
        drawn = iter(drawn or [])
        laid = []
        for runs in p:
            row = []
            for run in runs:
                if run[0] != "math":
                    row.append(run)
                    continue
                svg = next(drawn, None)
                box = None
                if svg:
                    try:
                        box = texmath.MathBox(svg, pdf.BODY, width_px)
                    except Exception:  # noqa: BLE001 (a drawing the writer cannot read prints as its text)
                        box = None
                row.append(("math", box, run[2]) if box else ("text", run[3]))
            laid.append(row)
        out.append(laid)
    return out


# A PDF attachment in the record's PDF (decided 2026-11-12). With the person's
# "Append PDFs" on (append_pdfs, 2.x's own switch for appending; decided 2026-11-12: match 2.x, so
# inc_files_pdf, which in 2.x only lists the files, does not append), each attached file whose name ends in .pdf has its pages put after the
# record's own pages, as 2.x's PDF export does when appending. One that cannot be read is named in the record's
# Attachments list with the reason, and the export goes on, where 2.x leaves it out and notifies the person.
# PDF/A (archival) output never takes another file's pages: the Platform's writer vouches for every page of a PDF/A file
# (embedded fonts, the output intent, the metadata), and a page copied from an arbitrary PDF may break that. So the
# archival copy names each PDF attachment as not added. 2.x appends in PDF/A too, without checking.
_PDF_PREFS = ("append_pdfs",)      # the Compatibility API's preference name
ARCHIVAL_NOTE = "not added to an archival (PDF/A) copy, which holds only pages written for it"


def _on(v):
    text = str(v if v is not None else "").strip().lower()
    return text in ("1", "true", "yes", "on")


def wants_attached_pdfs(tx, p):
    """Whether this person's record PDFs carry their attached PDFs."""
    row = tx.one("SELECT prefs FROM oap.users WHERE id = :u", u=p.user_id)
    prefs = (row["prefs"] if row else None) or {}
    return any(_on(prefs.get(k)) for k in _PDF_PREFS)


def _pdf_pages(data):
    """(clean bytes, page count) of a PDF another export can append, or (None, the reason in plain words)."""
    try:
        import pypdf
    except ImportError:
        return None, "this server cannot read PDF files yet"
    # A file written without its cross-reference table (no startxref) is read the way PDF viewers read it: on a second
    # try the table is rebuilt from the objects in the file. One that still cannot be read is named, not appended.
    tries = [data]
    if b"startxref" not in data[-2048:]:
        tries.append(data.rstrip() + b"\nstartxref\n0\n%%EOF\n")
    for attempt in tries:
        try:
            reader = pypdf.PdfReader(io.BytesIO(attempt), strict=False)
            if reader.is_encrypted and not reader.decrypt(""):
                return None, "it is protected by a password"
            out = pypdf.PdfWriter()
            out.append(reader)
            if not len(out.pages):
                continue
            buf = io.BytesIO()
            out.write(buf)
            return buf.getvalue(), len(out.pages)
        except Exception:  # noqa: BLE001 (pypdf raises many kinds for a damaged file; any of them means: not appended)
            continue
    return None, "it could not be read as a PDF"


def attached_pdfs(tx, store, recs, archival=False, limit_mb=None):
    """{record rid: {upload id: (bytes or None, page count or the reason it is not added)}} for each attached PDF.
    limit_mb (the site's OAP_EXPORT_MAX_MB) caps the attached PDFs one export reads in all: one that would pass it is
    named as not added and never read."""
    out = {}
    left = int(limit_mb) * 1024 * 1024 if limit_mb and int(limit_mb) > 0 else None
    for r in recs:
        found = {}
        for f in files_of(tx, r):
            if not str(f["real_name"] or "").lower().endswith(".pdf"):
                continue
            if archival:
                found[f["id"]] = (None, ARCHIVAL_NOTE)
                continue
            if left is not None and int(f["size"] or 0) > left:
                found[f["id"]] = (None, "the attached PDFs pass this export's limit of %d MB" % int(limit_mb))
                continue
            try:
                with store.open(bytes(f["sha256"])) as fh:
                    data = fh.read() if left is None else fh.read(left + 1)     # never past the limit, whatever size says
            except Exception:  # noqa: BLE001 (a file missing from the store is named, never breaks the export)
                found[f["id"]] = (None, "the file could not be read from the file store")
                continue
            if left is not None:
                if len(data) > left:
                    found[f["id"]] = (None, "the attached PDFs pass this export's limit of %d MB" % int(limit_mb))
                    continue
                left -= len(data)
            found[f["id"]] = _pdf_pages(data)
        out[r["_rid"]] = found
    return out


def _attachment_note(entry):
    blob, said = entry
    if blob is not None:
        return "its %d page%s follow this record" % (said, "" if said == 1 else "s")
    return said if said == ARCHIVAL_NOTE else "not added to this PDF: %s" % said


def to_pdf(recs, title, archival=False, attached=None, tz=None):
    """The records' PDF. attached (attached_pdfs) puts each attached PDF's pages after its record's own pages.
    tz: the zone of the person it is made for (timefmt.viewer_zone, D.5152); every time is shown in it, with the zone
    named. Without it, the installation's."""
    tz = tz or timefmt.zone()

    def at(v):
        return timefmt.shown(v, tz, seconds=True) if v not in (None, "") else v
    doc = pdf.Document(title=title, subject="LabLynx OAP record export", archival=archival)
    math = _main_text_math(recs)
    plan = []                          # (own pages before the inserted ones, [PDF bytes, ...]) per record
    for i, r in enumerate(recs):
        if i:
            doc._new_page()
        mine = (attached or {}).get(r.get("_rid")) or {}
        doc.heading(r.get("title") or "Untitled")
        for label, key in (("Type", "type"), ("Date", "date"), ("Owner", "fullname"), ("Team", "team_name"),
                           ("Category", "category_title"), ("Status", "status_title"), ("Tags", "tags"),
                           ("Custom id", "custom_id"), ("Unique id", "elabid"), ("Created", "created_at"),
                           ("Last change", "modified_at"), ("Locked", "locked"), ("Rating", "rating")):
            v = r.get(key)
            if key in ("created_at", "modified_at"):
                v = at(v)
            if key == "tags" and v:
                v = ", ".join(v.split("|"))
            doc.field(label, "" if v is None else v)
        doc.subheading("Main text")
        if math[i]:
            doc.flow(math[i])
        else:
            doc.paragraph(S.body_text(r.get("body")) or "(empty)")
        ef = extra_fields(r)
        if ef:
            doc.subheading("Extra fields")
            for name, spec in ef.items():
                v = spec.get("value") if isinstance(spec, dict) else spec
                if isinstance(v, (list, dict)):
                    v = json.dumps(v)
                unit = spec.get("unit") if isinstance(spec, dict) else None
                said = evaluator.words(spec)              # #9 R25, R77: a result with no number says so in words
                if said is not None:
                    doc.field(name, said)
                    continue
                doc.field(name, ("%s %s" % (v, unit)) if unit and v not in (None, "") else ("" if v is None else v))
        if r.get("steps"):
            doc.subheading("Steps")
            for s in r["steps"]:
                doc.paragraph("[%s] %s" % ("x" if int(s.get("finished") or 0) else " ", s.get("body") or ""))
        links = (r.get("experiments_links") or []) + (r.get("items_links") or [])  # Compatibility API field names
        if links:
            doc.subheading("Linked records")
            for ln in links:
                doc.paragraph("%s #%s: %s" % (ln.get("page") or ln.get("type") or "", ln.get("entityid"),
                                              ln.get("title") or ""))
        if r.get("uploads"):
            doc.subheading("Attachments")
            for u in r["uploads"]:
                doc.paragraph("%s (%s bytes, SHA-256 %s)%s" % (u.get("real_name"), u.get("filesize"), u.get("hash"),
                                                               (": " + u["comment"]) if u.get("comment") else ""))
                if mine.get(u.get("id")):
                    doc.paragraph("PDF attachment: %s." % _attachment_note(mine[u["id"]]), size=8, gray=0.25)
        if r.get("comments"):
            doc.subheading("Comments")
            for cm in r["comments"]:
                doc.paragraph("%s, %s: %s" % (cm.get("fullname"), at(cm.get("created_at")), cm.get("comment")))
        if r.get("changelog"):
            doc.subheading("Change history")
            for e in r["changelog"]:
                # lxnum-123: begin (an identifier changed with a reason: Entry Numbering, held from a Platform release)
                doc.paragraph("%s  %s  %s: %s%s%s" % (at(e.get("created_at")), e.get("fullname") or "", e.get("target") or "",
                                                      e.get("content") or "",
                                                      " (was %s)" % e["old_value"] if e.get("reason") and e.get("old_value") else "",
                                                      " - reason: %s" % e["reason"] if e.get("reason") else ""),
                              size=8, gray=0.25)
                # lxnum-123: instead
                #> doc.paragraph("%s  %s  %s: %s" % (e.get("created_at"), e.get("fullname") or "", e.get("target") or "",
                #>                                   e.get("content") or ""), size=8, gray=0.25)
                # lxnum-123: end
        blobs = [blob for blob, _said in mine.values() if blob is not None]
        if blobs:
            plan.append((len(doc.pages), blobs, sum(n for blob, n in mine.values() if blob is not None)))
    data = doc.bytes(inserted={at: n for at, _blobs, n in plan})
    if not plan:
        return data
    import pypdf
    out = pypdf.PdfWriter(clone_from=pypdf.PdfReader(io.BytesIO(data)))
    for at, blobs, _n in reversed(plan):          # from the end, so each position still counts only own pages before it
        for blob in reversed(blobs):              # each at the same place, last first, so they read in the record's order
            out.merge(at, io.BytesIO(blob))
    buf = io.BytesIO()
    out.write(buf)
    return buf.getvalue()


def _folder(r):
    return "%s - %s - %s" % (slug(r.get("category_title") or r.get("type")), slug(r.get("title")),
                             (r.get("elabid") or "")[-8:])


def files_of(tx, rec):
    rows = tx.all("SELECT id, real_name, sha256, size, mime FROM oap.uploads WHERE rid = :rid AND state = 1 "
                  "ORDER BY id", rid=rec["_rid"])
    return rows


def pdf_attached_mb(cfg):
    """The most attached PDF one PDF export reads: the site's export limit, never above PDF_ATTACHED_MAX_MB, never off."""
    mb = _export_mb(cfg)
    return min(mb, PDF_ATTACHED_MAX_MB) if mb > 0 else PDF_ATTACHED_MAX_MB


def check_pdf_size(recs):
    """413 before a PDF is built when the records' text passes PDF_MAX_TEXT_BYTES, so its memory stays bounded."""
    total = sum(len(json.dumps(r, default=str)) for r in recs)
    if total > PDF_MAX_TEXT_BYTES:
        raise errors.OAPError(413, "This export is too large for one PDF.",
                              "The records come to %d MB of text; one PDF carries at most %d MB. Export fewer records, "
                              "or export as ZIP." % (total // (1024 * 1024), PDF_MAX_TEXT_BYTES // (1024 * 1024)))


def _export_mb(cfg):
    return int(getattr(cfg, "export_max_mb", 1024) or 0)


def check_size(tx, cfg, recs):
    """413 before a ZIP or .eln is built when the records' attachments pass the site's limit, OAP_EXPORT_MAX_MB
    (1024 MB by default). The archive is written to a temporary file, not memory, so this bounds the disk one export
    may take and how long it runs (security code review of the 0.3.0 test copy, F-003)."""
    limit = _export_mb(cfg)
    if limit <= 0:
        return
    rids = sorted({r["_rid"] for r in recs if r.get("_rid") is not None})
    total = tx.val("SELECT coalesce(sum(size), 0) FROM oap.uploads WHERE rid = ANY(CAST(:r AS bigint[])) AND state = 1",
                   r=rids) if rids else 0
    if int(total or 0) > limit * 1024 * 1024:
        raise errors.OAPError(413, "This export is too large.",
                              "Its attachments come to %d MB; one export carries at most %d MB. Export fewer records."
                              % (int(total) // (1024 * 1024), limit))


def spool(store):
    """An unlinked temporary file in the file store's spool folder (F-003), or the system's when it names none."""
    folder = getattr(store, "spool_dir", None) or (os.path.join(store.root, "tmp") if getattr(store, "root", None) else None)
    if folder:
        os.makedirs(folder, exist_ok=True)
    return tempfile.TemporaryFile(dir=folder, prefix="export-")


def copy_member(z, arcname, store, sha):
    """One attachment into the archive, CHUNK at a time, never read whole (F-003)."""
    with store.open(sha) as src, z.open(arcname, "w", force_zip64=True) as dst:
        shutil.copyfileobj(src, dst, CHUNK)


def chunks(fh):
    """A rendered file's bytes in CHUNK pieces; closes it at the end."""
    try:
        for piece in iter(lambda: fh.read(CHUNK), b""):
            yield piece
    finally:
        fh.close()


def to_zip(tx, store, recs, title, archival=False, attached=None, out=None, with_attached=False, tz=None):
    """The ZIP (ZIP-A when archival). Written into `out` (a file) when given, and `out` returned; otherwise its bytes.
    with_attached reads each record's attached PDFs for that record alone, as its PDF is made (F-003)."""
    target = out if out is not None else io.BytesIO()
    stamp = dt.datetime.now(timefmt.zone()).strftime("%Y-%m-%d")
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as z:
        for r in recs:
            folder = _folder(r)
            mine = attached if attached is not None else (attached_pdfs(tx, store, [r], archival) if with_attached else None)
            z.writestr("%s/%s-LabLynx_OAP-%s.pdf" % (folder, stamp, "PDFA" if archival else "PDF"),
                       to_pdf([r], r.get("title") or title, archival, mine, tz))
            del mine
            z.writestr("%s/export.json" % folder, json.dumps(_public(r), ensure_ascii=False, indent=1))
            seen = set()
            for f in files_of(tx, r):
                name = eln.member_name(f["real_name"], f["id"])
                if name in seen:
                    name = "%d-%s" % (f["id"], name)
                seen.add(name)
                copy_member(z, "%s/%s" % (folder, name), store, bytes(f["sha256"]))
    return out if out is not None else target.getvalue()


def _key(rec):
    return (rec["_kind"], rec["id"])


def with_linked(tx, p, recs, base_url, changelog=True):
    """The records an .eln carries, as 2.x's .eln export packs them (decided 2026-11-10: match
    2.x): each record, then, depth-first and once each, every record it links to and every record that links to
    it, and theirs in turn. A record the requester may not read (or that is gone) is left out, as MakeEln skips one
    that refuses it. Each record carries "_mentions": the (kind, id) of the records it links to, in the order of its
    links to entries then to items; records linking to it are packed but not mentioned, as in MakeEln."""
    out, seen = [], set()
    stack = list(reversed(recs))
    while stack:
        item = stack.pop()
        if isinstance(item, tuple):          # a linked record not loaded yet
            if item in seen:
                continue
            code, rid = item
            try:
                kind = K.get(code)
                rec = records(tx, p, kind, [rid], base_url, changelog=changelog)[0]
            except errors.OAPError:
                seen.add(item)
                continue
        else:
            rec = item
        key = _key(rec)
        if key in seen:
            continue
        seen.add(key)
        # oap-vocabulary: begin compatibility-api - a record's links in the read shape's field names (Charter Article 8)
        mentions = [(ln.get("type") or code, ln["entityid"])
                    for code in ("experiments", "items") for ln in rec.get(code + "_links") or []]
        related = [(code, ln["entityid"])
                   for code in ("experiments", "items") for ln in rec.get("related_%s_links" % code) or []]
        # oap-vocabulary: end
        rec = dict(rec, _mentions=mentions)
        out.append(rec)
        stack.extend(reversed(mentions + related))
    return out


def render(tx, cfg, p, kind, ids, fmt, base_url, single=False, changelog=True, recs=None, to_file=False):
    """(data, file name). data is bytes; with to_file, an open file positioned at its start, which a ZIP, ZIP-A or
    .eln is written into rather than built in memory (F-003). The caller sends it on with chunks() and closes it."""
    check_format(fmt)
    if recs is None:
        # A CSV prints CSV_COLUMNS and the extra fields, so it
        # reads no history, comments, steps, files, links or reservations for each record
        only = set(CSV_COLUMNS) | {"metadata"} if fmt == "csv" else None
        recs = records(tx, p, kind, ids, base_url, changelog=changelog and fmt != "csv", only=only)
    stamp = dt.datetime.now(timefmt.zone()).strftime("%Y-%m-%d-%H%M%S")
    base = slug(recs[0].get("title")) if single and recs else "%s-export" % stamp
    if fmt == "json":
        data = json.dumps(_public(recs[0]) if single else [_public(r) for r in recs], ensure_ascii=False).encode()
    elif fmt == "csv":
        data = to_csv(recs)
    elif fmt in ("pdf", "pdfa"):
        check_pdf_size(recs)
        attached = attached_pdfs(tx, fstore.for_settings(cfg), recs, fmt == "pdfa", pdf_attached_mb(cfg)) \
            if wants_attached_pdfs(tx, p) else None
        data = to_pdf(recs, recs[0].get("title") if single and recs else "Export", fmt == "pdfa", attached,
                      timefmt.viewer_zone(tx, p))
    elif fmt in ("zip", "zipa"):
        check_size(tx, cfg, recs)
        store = fstore.for_settings(cfg)
        tz = timefmt.viewer_zone(tx, p)          # D.5152: each record's PDF shows the person's time zone
        data = _archive(store, to_file, lambda out: to_zip(tx, store, recs, base, fmt == "zipa", out=out, tz=tz,
                                                           with_attached=wants_attached_pdfs(tx, p)))
    else:   # eln
        packed = with_linked(tx, p, recs, base_url, changelog=changelog)
        check_size(tx, cfg, packed)
        store = fstore.for_settings(cfg)
        data = _archive(store, to_file, lambda out: eln.build(tx, store, packed, stamp, base_url, files_of, out=out))
    if to_file and isinstance(data, bytes):
        data = io.BytesIO(data)
    ext = {"eln": "eln", "zip": "zip", "zipa": "zip", "pdf": "pdf", "pdfa": "pdf", "csv": "csv", "json": "json"}[fmt]
    return data, "%s.%s" % (base, ext)


def _archive(store, to_file, build):
    """Write an archive into a spool file (F-003): the file, at its start, with to_file; otherwise its bytes."""
    fh = spool(store)
    try:
        build(fh)
        fh.seek(0)
        if to_file:
            return fh
        data = fh.read()
    except BaseException:
        fh.close()
        raise
    fh.close()
    return data
