# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Who may change a formula (#103 R102 (3); #9 R10, R44, R56, R57).

A formula is a `[fx: ...]` token inside an extra field's description (#9 R44); the `[fx-used: ...]` token beside it
records a value and is not a formula (#9 R57). Only a system administrator can create, change or remove one, on every
route and every import, not only on the screen. A save that leaves every formula exactly as it was isn't a formula
change. Not refused, for anyone allowed to make them: a record made from a template, or a copy, when the server itself
copies each formula unchanged from the saved source; deleting a whole record or template; and deleting a whole
calculated field, with its formula, from the person's own experiment or resource while it is neither locked nor signed.
For anyone else, an import that brings in a formula, or copying a calculated field into another template, is refused,
even if the formula is unchanged. Every allowed formula change is audited. (A refused one is recorded with the other
refused tries, R108.)
"""
import re

from .. import errors
from ..audit import writer as audit

_TOKEN = re.compile(r"\[fx:[^\]]*\]")
REFUSED = "Only a system administrator can create, change or remove a formula."


def of(metadata):
    """{field name: (formula token, ...)} for every extra field whose description holds one."""
    out = {}
    fields = (metadata or {}).get("extra_fields") if isinstance(metadata, dict) else None
    if not isinstance(fields, dict):
        return out
    for name, f in fields.items():
        desc = f.get("description") if isinstance(f, dict) else None
        if isinstance(desc, str):
            tokens = tuple(_TOKEN.findall(desc))
            if tokens:
                out[name] = tokens
    return out


def _sysadmin(p):
    return bool(p.is_sysadmin) and not p.acting and not p.job


def on_create(p, metadata, template_metadata=None):
    """A new record's formulas: none, or exactly the template's that the server copies, unless a system administrator."""
    new = of(metadata)
    if not new or _sysadmin(p):
        return
    if template_metadata is not None and new == {k: v for k, v in of(template_metadata).items() if k in new}:
        return
    raise errors.forbidden(REFUSED)


def on_change(tx, p, actor, kind, row, old_meta, new_meta, signed):
    """A metadata save: refuse a formula change by anyone but a system administrator, except deleting a whole field
    from one's own experiment or resource while it is neither locked nor signed. Audit what is allowed."""
    old, new = of(old_meta), of(new_meta)
    if old == new:
        return
    fields_after = (new_meta or {}).get("extra_fields") if isinstance(new_meta, dict) else None
    fields_after = fields_after if isinstance(fields_after, dict) else {}
    changed = sorted(set(old) | set(new), key=str)
    changed = [n for n in changed if old.get(n) != new.get(n)]
    whole_field_removed = all(n in old and n not in fields_after for n in changed)
    if not _sysadmin(p):
        own = row.get("owner_id") == p.user_id and not kind.is_template
        if not (whole_field_removed and own and not row.get("locked") and not signed):
            raise errors.forbidden(REFUSED)
    for n in changed:
        audit.write(tx, actor, "formula.remove_field" if n not in fields_after else "formula.change", kind_id=kind.id,
                    record_id=row["id"], rid=row["rid"], team_id=row["team_id"], target="formula:%s" % n,
                    old=" ".join(old.get(n, ())) or None, new=" ".join(new.get(n, ())) or None)
