# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Values copied from linked records stay private (#103 R117; #9 R38, R40, R52, R57).

A calculated field may read a field of a record its own record links to, through a link field (an extra field of type
items or experiments whose value is the linked record's id): `[fx: ... Material > Minimum tensile strength ...]`. The
value read is frozen in the `[fx-used: Material > Minimum tensile strength = 250 MPa on 2026-08-25]` token.

If the reader can't open the linked record (or access can't be checked, or the record no longer exists), the answer
leaves out the copied value, in the fx-used token too, and every result that depends on it, directly or through another
calculated field: each such field answers value null and state 'unavailable'. Nothing else changes, and the saved
values never change because of who is looking. This module makes the reader's view; it never writes.

Covered here: every record answer that carries metadata (REC-01 with full or a search, REC-03, the batch read) and
the record's history (REC-03's changelog, X-11). Still to cover under R117 (see build/oap-1.0.0-requirements.json):
search and filters on those values, sorting and totals, exports, PDFs and files, the structured query, and
recalculation from frozen copies on save.
"""
import copy
import json
import re

from ..perms import engine

UNAVAILABLE = "unavailable"
RESULT_KEYS = ("value", "state", "inputs", "left_out", "entries")     # a calculated field's answer (evaluator.py)
LINK_TYPES = ("items", "experiments")
_FX = re.compile(r"\[fx:([^\]]*)\]")
_USED = re.compile(r"\[fx-used:\s*([^>\]=]+?)\s*>([^\]=]*)=([^\]]*)\]")


def _fields(meta):
    f = meta.get("extra_fields") if isinstance(meta, dict) else None
    return f if isinstance(f, dict) else {}


def _links(fields):
    """{link field name: (kind code, record id)} for every link field with a value."""
    out = {}
    for name, f in fields.items():
        if isinstance(f, dict) and f.get("type") in LINK_TYPES:
            try:
                out[name] = (f["type"], int(str(f.get("value")).strip()))
            except (TypeError, ValueError, KeyError):
                continue
    return out


def _links_of(fields, cache):
    """_links(fields), worked out once per metadata for one answer (D.5710): a full list asks for each row's links in
    prime(), shown_from() and hidden_fields(), and every answer is the same. cache is the answer's own _opens() cache;
    the entry keeps the fields it was made from, so a different dict is never answered from it."""
    if cache is None:
        return _links(fields)
    key = ("_links", id(fields))
    hit = cache.get(key)
    if hit is None or hit[0] is not fields:
        hit = cache[key] = (fields, _links(fields))
    return hit[1]


def _formula(f):
    desc = f.get("description") if isinstance(f, dict) else None
    return " ".join(_FX.findall(desc)) if isinstance(desc, str) else ""


def _opens(tx, p, kind_code, rec_id, cache):
    key = (kind_code, rec_id)
    if key not in cache:
        from . import kinds as K
        from . import service as S
        try:
            row = S.fetch(tx, p, K.get(kind_code), rec_id, full=False)
            cache[key] = bool(row is not None and row["state"] != 3 and not engine.out_of_reach(p, row)
                              and engine.check(p, row, engine.READ))
        except Exception:                      # noqa: BLE001 - access that can't be checked is unavailable
            cache[key] = False
    return cache[key]


def prime(tx, p, metas, cache):
    """Fill the cache _opens() keeps with every linked record these metadata name, in one statement per kind, so a list
    of records checks its linked records together and not one at a time (D.5696). The judgement is _opens()'s own: a
    record answers True only if it exists, is not deleted, is in reach and the reader may read it."""
    from . import kinds as K
    from . import service as S
    wanted = {}
    for meta in metas:
        for code, rid in _links_of(_fields(meta), cache).values():
            if (code, rid) not in cache:
                wanted.setdefault(code, set()).add(rid)
    for code, ids in wanted.items():
        try:
            rows = S.fetch_many(tx, p, K.get(code), ids, full=False)
        except Exception:                      # noqa: BLE001 - _opens() then checks each one by itself, as before
            continue
        for rid in ids:
            row = rows.get(rid)
            try:
                cache[(code, rid)] = bool(row is not None and row["state"] != 3 and not engine.out_of_reach(p, row)
                                          and engine.check(p, row, engine.READ))
            except Exception:                  # noqa: BLE001 - access that can't be checked is unavailable
                cache[(code, rid)] = False
    return cache


def hidden_fields(tx, p, meta, cache=None):
    """(the link fields the reader can't open, the calculated fields whose results depend on them)."""
    fields = _fields(meta)
    cache = {} if cache is None else cache
    closed = {name for name, (k, i) in _links_of(fields, cache).items() if not _opens(tx, p, k, i, cache)}
    if not closed:
        return closed, set()
    formulas = {name: _formula(f) for name, f in fields.items() if _formula(f)}
    hidden = set()
    for name, text in formulas.items():
        if any(re.search(r"(^|[^\w])%s\s*>" % re.escape(link), text) for link in closed):
            hidden.add(name)
    grew = True
    while grew:                                # through other calculated fields
        grew = False
        for name, text in formulas.items():
            if name not in hidden and any(re.search(r"(^|[^\w>])%s([^\w]|$)" % re.escape(h), text) for h in hidden):
                hidden.add(name)
                grew = True
    return closed, hidden


def reader_view(tx, p, meta, cache=None):
    """The metadata as this reader may see it: unchanged when nothing is closed to them."""
    if not isinstance(meta, dict):
        return meta
    closed, hidden = hidden_fields(tx, p, meta, cache)
    if not closed:
        return meta
    out = copy.deepcopy(meta)
    for name, f in _fields(out).items():
        if not isinstance(f, dict):
            continue
        desc = f.get("description")
        if isinstance(desc, str):
            f["description"] = _USED.sub(
                lambda m: "[fx-used: %s >%s= %s]" % (m.group(1), m.group(2), UNAVAILABLE)
                if m.group(1).strip() in closed else m.group(0), desc)
        if name in hidden:
            for k in RESULT_KEYS:              # no inputs named, no count of entries left out: nothing that suggests it
                f.pop(k, None)
            f["value"] = None
            f["state"] = UNAVAILABLE
    return out


def redact_history(tx, p, meta, entries, cache=None):
    """History entries as this reader may see them: a change of a field whose value they can't see, or whose text
    holds a value copied from a record they can't open, answers null with state 'unavailable'; a whole-metadata entry
    is shown through the reader's view."""
    closed, hidden = hidden_fields(tx, p, meta if isinstance(meta, dict) else {}, cache)
    if not closed:
        return entries
    out = []
    for e in entries:
        target = str(e.get("target") or "")
        texts = " ".join(str(e.get(k) or "") for k in ("content", "old_value"))
        copied = any(re.search(r"fx-used:\s*%s\s*>" % re.escape(c), texts) for c in closed)
        if target.startswith("metadata_") and (target[len("metadata_"):] in hidden or copied):
            e = dict(e, content=None, old_value=None, state=UNAVAILABLE)
        elif target == "metadata":
            e = dict(e)
            for k in ("content", "old_value"):
                try:
                    v = json.loads(e[k]) if e.get(k) else None
                except ValueError:
                    v = None
                if isinstance(v, dict):
                    e[k] = json.dumps(reader_view(tx, p, v, cache))
                elif copied:
                    e[k] = None
                    e["state"] = UNAVAILABLE
        out.append(e)
    return out


def redact_answer(tx, p, out, cache=None, meta=None):
    """A record answer's metadata and metadata_decoded, as this reader may see them, and its history. meta: the answer's
    metadata already decoded by the caller (a list decodes each row once, D.5696)."""
    if out.get("metadata") is None and out.get("metadata_decoded") is None:
        return out
    if meta is None:
        meta = out.get("metadata_decoded")
    if meta is None:
        try:
            meta = json.loads(out["metadata"])
        except (TypeError, ValueError):
            return out
    if out.get("changelog"):
        out["changelog"] = redact_history(tx, p, meta, out["changelog"], cache)
    view = reader_view(tx, p, meta, cache)
    if view is meta:
        return out
    if "metadata" in out and out["metadata"] is not None:
        out["metadata"] = json.dumps(view)
    if "metadata_decoded" in out:
        out["metadata_decoded"] = view
    return out


def shown_links(tx, p, pairs, cache=None):
    """The linked records whose copied values this reader sees in these records' answers, as (kind_id, id) pairs: each link
    field's record that the reader can open and that a calculated field or a frozen copy of these records reads. Their
    values are disclosed with the record, so the access entry names them too (#103 R117, R107 (2))."""
    from . import kinds as K
    if not pairs:
        return []
    cache = {} if cache is None else cache
    out = []
    for k in sorted({k for k, _i in pairs}):
        ids = sorted({i for kk, i in pairs if kk == k})
        found = tx.all("SELECT metadata FROM oap.records WHERE kind_id = :k AND id = ANY(CAST(:i AS int[])) "
                       "AND jsonb_typeof(metadata->'extra_fields') = 'object' "
                       # only a record with a field that links another record can show a copied value (keeps a long list fast)
                       "AND EXISTS (SELECT 1 FROM jsonb_each(metadata->'extra_fields') e "
                       "WHERE e.value->>'type' IN ('items', 'experiments'))", k=k, i=ids)
        out.extend(shown_from(tx, p, [r["metadata"] for r in found], cache))
    return out


def shown_from(tx, p, metas, cache=None):
    """shown_links() for metadata already read (a list's own rows, as saved, before the reader's view is made), so the
    access entry of a full list does not read every record a second time (D.5696). Same rule, same answer."""
    from . import kinds as K
    cache = {} if cache is None else cache
    prime(tx, p, metas, cache)
    out = []
    for meta in metas:
        fields = _fields(meta)
        links = _links_of(fields, cache)
        if not links:
            continue
        text = " ".join(f["description"] for f in fields.values()
                        if isinstance(f, dict) and isinstance(f.get("description"), str))
        for name, (code, rid) in links.items():
            if re.search(r"(^|[^\w])%s\s*>" % re.escape(name), text) and _opens(tx, p, code, rid, cache):
                out.append((K.get(code).id, rid))
    return out


def hidden_rids(tx, p, kind_id, names=(), like=None, narrow_sql=None, narrow_params=None):
    """(rids of this kind where the reader can't see some value, {name: rids where that field's value is hidden}),
    over the records the reader may read that have a link field. For the structured query and the extended search.
    like: only records whose search_text holds this ILIKE pattern, for a search that can find no other (the list
    search q, #103 R48), so the trigram index narrows the records read here to the ones the search can find.
    narrow_sql, narrow_params: an SQL condition on r and its parameters, the list's own filters (team, scope, state,
    category, ...): the search can only return rows that pass them, so only those rows are read here (D.5693). The
    condition is a pass-through (_sql), so tests/sqlcheck.py checks it at each caller (D.5704)."""
    cond, perm = engine.list_filter(p, engine.READ)
    if narrow_sql:
        cond += " AND (" + narrow_sql + ")"
        perm = dict(narrow_params or {}, **perm)
    if like is not None:
        cond += " AND r.search_text ILIKE :r117_like"
        perm = dict(perm, r117_like=like)
    rows = tx.all("SELECT r.rid, r.metadata FROM oap.records r WHERE r.kind_id = :r117_k AND r.state <> 3 AND " + cond +
                  " AND EXISTS (SELECT 1 FROM jsonb_each(CASE WHEN jsonb_typeof(r.metadata->'extra_fields') = 'object' "
                  "THEN r.metadata->'extra_fields' ELSE '{}'::jsonb END) e "
                  "WHERE e.value->>'type' IN ('items', 'experiments'))", r117_k=kind_id, **perm)
    cache, every, by_name = {}, [], {n: [] for n in names}
    prime(tx, p, [r["metadata"] for r in rows], cache)
    for r in rows:
        closed, hidden = hidden_fields(tx, p, r["metadata"], cache)
        if closed:
            every.append(r["rid"])
        for n in names:
            if n in hidden:
                by_name[n].append(r["rid"])
    return every, by_name


def keep_hidden(tx, p, saved, incoming):
    """What a reader saves never clears or overwrites what is hidden from them (#9 R40): for each field whose value they
    can't see, the saved value (and state) is kept, and in every description the fx-used token of a linked record they
    can't open is put back as saved. Returns the metadata to store."""
    if not isinstance(saved, dict) or not isinstance(incoming, dict):
        return incoming
    closed, hidden = hidden_fields(tx, p, saved)
    if not closed:
        return incoming
    out = copy.deepcopy(incoming)
    old_f, new_f = _fields(saved), _fields(out)
    for name, f in new_f.items():
        if not isinstance(f, dict) or not isinstance(old_f.get(name), dict):
            continue
        before = old_f[name]
        if name in hidden:                     # the saved answer, exactly: its value and any state it was saved with
            for k in RESULT_KEYS:
                f.pop(k, None)
                if k in before:
                    f[k] = copy.deepcopy(before[k])
            f.setdefault("value", None)
        desc, old_desc = f.get("description"), before.get("description")
        if isinstance(desc, str) and isinstance(old_desc, str):
            kept = {m.group(1).strip(): m.group(0) for m in _USED.finditer(old_desc) if m.group(1).strip() in closed}
            f["description"] = _USED.sub(lambda m: kept.get(m.group(1).strip(), m.group(0)), desc)
    return out
