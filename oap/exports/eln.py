# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The .eln format: a ZIP holding an RO-Crate 1.1 (the ELN Consortium's exchange format), written and
read from the published RO-Crate and ELN file format specifications.

Layout written:
    <stamp>-export/ro-crate-metadata.json
    <stamp>-export/<record folder>/export.json      the record in LabLynx OAP's read shape
    <stamp>-export/<record folder>/<attachment>     each current attachment
An export of a record also carries every record it links to and every record linking to it, and theirs in turn, as
2.x does (exports.render.with_linked); a record's dataset names the ones it links to in "mentions".
In the crate graph every record is a Dataset (name, text, dateCreated, dateModified, author,
keywords, identifier, genre, variableMeasured for extra fields, hasPart for its files) and every
file a File with contentSize, encodingFormat and sha256.
"""
import io
import json
import posixpath
import zipfile

from .. import errors

def member_name(name, upload_id):
    """An attachment's name as an archive member inside its record's folder: the last part of the name only, with
    no backslash, control character or '..'. A name carried from 2.x passed no upload check, and '../' in it would
    make an archive that writes outside the folder when extracted."""
    text = "".join(c for c in str(name or "") if ord(c) >= 32 and ord(c) != 127).replace("\\", "/")
    text = posixpath.basename(text).strip()
    if text in ("", ".", ".."):
        text = "file-%s" % upload_id
    return text


# oap-vocabulary: begin elab-facing - the genre words 2.x writes into an .eln, which importers read
# A dataset's genre, in the words 2.x writes into an .eln (measured on the demonstration server 2026-11-12: "experiment" and
# "resource"); an importer, 2.x's own included, takes each entry's kind from it.
GENRE = {"experiments": "experiment", "items": "resource", "experiments_templates": "experiment template",
         "items_types": "resource template"}
# oap-vocabulary: end
CONTEXT = "https://w3id.org/ro/crate/1.1/context"
CONFORMS = "https://w3id.org/ro/crate/1.1"


def build(tx, store, recs, stamp, base_url, files_of, out=None):
    """The .eln (RO-Crate). Written into `out` (a file) when given, and `out` returned; otherwise its bytes. Each
    attachment is copied into it in pieces, never read whole (render.copy_member; F-003)."""
    from .render import _folder, _public, copy_member, extra_fields   # one folder naming for zip and eln
    root = "%s-export" % stamp
    graph = [
        {"@id": "ro-crate-metadata.json", "@type": "CreativeWork", "about": {"@id": "./"},
         "conformsTo": {"@id": CONFORMS}, "dateCreated": stamp,
         "sdPublisher": {"@id": "#publisher"}, "version": "1.0"},
        {"@id": "#publisher", "@type": "Organization", "name": "LabLynx Open Application Platform", "url": base_url},
    ]
    root_parts, people = [], {}
    # one folder per record, distinct, known before any dataset is written so a mention can name a later one
    folders, used = {}, set()
    for r in recs:
        folder = _folder(r)
        if folder in used:
            folder = "%s-%s-%s" % (folder, r.get("_kind"), r.get("id"))
        used.add(folder)
        folders[(r.get("_kind"), r.get("id"))] = folder
    buf = out if out is not None else io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for r in recs:
            folder = folders[(r.get("_kind"), r.get("id"))]
            ds_id = "./%s/" % folder
            root_parts.append({"@id": ds_id})
            parts = [{"@id": "./%s/export.json" % folder}]
            z.writestr("%s/%s/export.json" % (root, folder), json.dumps(_public(r), ensure_ascii=False, indent=1))
            graph.append({"@id": "./%s/export.json" % folder, "@type": "File", "name": "export.json",
                          "encodingFormat": "application/json", "description": "The record in the LabLynx OAP read shape"})
            seen = set()
            for f in files_of(tx, r):
                name = member_name(f["real_name"], f["id"])
                if name in seen:
                    name = "%d-%s" % (f["id"], name)
                seen.add(name)
                fid = "./%s/%s" % (folder, name)
                copy_member(z, "%s/%s/%s" % (root, folder, name), store, bytes(f["sha256"]))
                parts.append({"@id": fid})
                graph.append({"@id": fid, "@type": "File", "name": f["real_name"], "contentSize": str(f["size"]),
                              "encodingFormat": f["mime"], "sha256": bytes(f["sha256"]).hex()})
            pid = "#person-%s" % r.get("userid")
            people[pid] = {"@id": pid, "@type": "Person", "givenName": r.get("firstname"),
                           "familyName": r.get("lastname")}
            ds = {"@id": ds_id, "@type": "Dataset", "name": r.get("title"), "text": r.get("body") or "",
                  "dateCreated": r.get("created_at"), "dateModified": r.get("modified_at"),
                  "author": {"@id": pid}, "identifier": r.get("elabid"), "genre": GENRE.get(r.get("_kind"), r.get("_kind")),
                  "keywords": ",".join((r.get("tags") or "").split("|")) if r.get("tags") else "",
                  "url": r.get("sharelink"), "hasPart": parts}
            # the records it links to, as 2.x's .eln export names them; only those packed in this crate
            mentions = [{"@id": "./%s/" % folders[m]} for m in r.get("_mentions") or [] if m in folders]
            if mentions:
                ds["mentions"] = mentions
            if r.get("date"):
                ds["temporal"] = r["date"]
            if r.get("category_title"):
                ds["about"] = r["category_title"]
            ef = extra_fields(r)
            if ef:
                ds["variableMeasured"] = [
                    {"@type": "PropertyValue", "propertyID": name,
                     "value": (spec.get("value") if isinstance(spec, dict) else spec),
                     **({"unitText": spec["unit"]} if isinstance(spec, dict) and spec.get("unit") else {}),
                     # the field's description carries its formula (#9 R44): kept for any reader of the crate
                     **({"description": spec["description"]}
                        if isinstance(spec, dict) and isinstance(spec.get("description"), str) and spec["description"]
                        else {})}
                    for name, spec in ef.items()]
            graph.append(ds)
        graph.extend(people.values())
        graph.insert(1, {"@id": "./", "@type": "Dataset", "name": "LabLynx OAP export", "datePublished": stamp,
                         "hasPart": root_parts})
        z.writestr("%s/ro-crate-metadata.json" % root,
                   json.dumps({"@context": CONTEXT, "@graph": graph}, ensure_ascii=False, indent=1))
    return out if out is not None else buf.getvalue()


def _metadata_of(z, member, max_bytes):
    """The record's whole metadata from the export.json beside it (#9 R45; D.3901): every extra field with its type,
    unit, group, options and description, and so its formula. None when the member is too large, is not this
    platform's read shape, or holds no extra fields; the importer then falls back to variableMeasured."""
    try:
        if max_bytes is not None and z.getinfo(member).file_size > max_bytes:
            return None
        with z.open(member) as fh:
            raw = fh.read(max_bytes + 1) if max_bytes is not None else fh.read()
        if max_bytes is not None and len(raw) > max_bytes:
            return None
        rec = json.loads(raw.decode("utf-8"))
        meta = rec.get("metadata") if isinstance(rec, dict) else None
        meta = json.loads(meta) if isinstance(meta, str) else meta
    except (KeyError, ValueError, UnicodeDecodeError, zipfile.BadZipFile):
        return None
    if not isinstance(meta, dict) or not isinstance(meta.get("extra_fields"), dict):
        return None
    return meta


def read(fileobj, max_entries=10000, max_bytes=None, max_records=None):
    """Parse an .eln: returns [{title, body, date, tags[], extra_fields{}, metadata, files:[(name, member, mime)]}].
    metadata is the record's whole metadata from its export.json when the crate carries one (see _metadata_of).
    Refuses a crate without ro-crate-metadata.json, and member paths that leave the archive. With max_bytes (the
    site's upload limit), ro-crate-metadata.json is refused when it unpacks to more than that; the
    importer caps each attached member and their total the same way as it copies them. With max_records (the site's
    OAP_IMPORT_MAX_RECORDS), a crate listing more records than that is refused with 413, before the importer creates
    any."""
    try:
        z = zipfile.ZipFile(fileobj)
    except zipfile.BadZipFile:
        raise errors.bad("This is not an .eln file: it is not a ZIP archive.")
    names = z.namelist()
    if len(names) > max_entries:
        raise errors.bad("This .eln file has too many entries.")
    metas = sorted((n for n in names if posixpath.basename(n) == "ro-crate-metadata.json"), key=len)
    if not metas:
        raise errors.bad("This .eln file has no ro-crate-metadata.json.")
    meta_path = metas[0]
    base = posixpath.dirname(meta_path)
    try:
        if max_bytes is None:
            raw = z.read(meta_path)
        else:
            if z.getinfo(meta_path).file_size > max_bytes:
                raise errors.OAPError(413, "The .eln file's contents are too large.",
                                      "Unpacked, it may hold up to %d bytes." % max_bytes)
            with z.open(meta_path) as fh:          # read no further than the limit, whatever the header says
                raw = fh.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise errors.OAPError(413, "The .eln file's contents are too large.",
                                      "Unpacked, it may hold up to %d bytes." % max_bytes)
        crate = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise errors.bad("The .eln file's ro-crate-metadata.json is not valid JSON.")
    graph = {e.get("@id"): e for e in (crate.get("@graph") or []) if isinstance(e, dict)}
    root = graph.get("./") or {}
    out = []

    def ids(v):
        v = v if isinstance(v, list) else ([v] if v else [])
        return [x.get("@id") for x in v if isinstance(x, dict) and x.get("@id")]

    for ds_id in ids(root.get("hasPart")):
        ds = graph.get(ds_id) or {}
        types = ds.get("@type") if isinstance(ds.get("@type"), list) else [ds.get("@type")]
        if "Dataset" not in types:
            continue
        if max_records and len(out) >= max_records:
            raise errors.OAPError(413, "This .eln file holds too many records.",
                                  "One import creates at most %d records. Split the file." % max_records)
        kw = ds.get("keywords") or []
        tags = [t.strip() for t in (kw.split(",") if isinstance(kw, str) else kw) if str(t).strip()]
        ef = {}
        for pv in (ds.get("variableMeasured") or []):
            if isinstance(pv, dict) and pv.get("propertyID"):
                spec = {"type": "text", "value": pv.get("value")}
                if pv.get("unitText"):
                    spec["unit"] = pv["unitText"]
                if isinstance(pv.get("description"), str) and pv["description"]:
                    spec["description"] = pv["description"]
                ef[str(pv["propertyID"])] = spec
        files, metadata = [], None
        for fid in ids(ds.get("hasPart")):
            f = graph.get(fid) or {}
            if f.get("@type") != "File":
                continue
            member = posixpath.normpath(posixpath.join(base, fid[2:] if fid.startswith("./") else fid))
            if member.startswith("..") or member.startswith("/") or member not in names:
                continue
            if posixpath.basename(fid) == "export.json":
                metadata = _metadata_of(z, member, max_bytes)
                continue
            files.append((f.get("name") or posixpath.basename(member), member, f.get("encodingFormat")))
        date = ds.get("temporal") or (str(ds.get("dateCreated") or "")[:10] or None)
        out.append({"title": ds.get("name") or "Untitled", "body": ds.get("text") or "", "date": date,
                    "tags": tags, "extra_fields": ef, "metadata": metadata, "files": files})
    return z, out
