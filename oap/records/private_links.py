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

Covered here: every record answer that carries metadata (REC-01 with full or a search, REC-03, the batch read).
Still to cover under R117 (see build/oap-1.0.0-requirements.json): history, search and filters on those values,
sorting and totals, exports, PDFs and files, the structured query, and recalculation from frozen copies on save.
"""
import copy
import json
import re

from ..perms import engine

UNAVAILABLE = "unavailable"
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


def hidden_fields(tx, p, meta, cache=None):
    """(the link fields the reader can't open, the calculated fields whose results depend on them)."""
    fields = _fields(meta)
    cache = {} if cache is None else cache
    closed = {name for name, (k, i) in _links(fields).items() if not _opens(tx, p, k, i, cache)}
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
            f["value"] = None
            f["state"] = UNAVAILABLE
    return out


def redact_answer(tx, p, out, cache=None):
    """A record answer's metadata and metadata_decoded, as this reader may see them."""
    if out.get("metadata") is None and out.get("metadata_decoded") is None:
        return out
    meta = out.get("metadata_decoded")
    if meta is None:
        try:
            meta = json.loads(out["metadata"])
        except (TypeError, ValueError):
            return out
    view = reader_view(tx, p, meta, cache)
    if view is meta:
        return out
    if "metadata" in out and out["metadata"] is not None:
        out["metadata"] = json.dumps(view)
    if "metadata_decoded" in out:
        out["metadata_decoded"] = view
    return out
