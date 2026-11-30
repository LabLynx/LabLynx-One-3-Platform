# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""An area's extra fields, worked out record by record, with none of the platform's own code. The acceptance tests
and the performance measurement compare the platform's one answer with this."""
import html
import json

NO_GROUP = 10 ** 6
TOP = 500


def _one(value):
    return html.unescape(str(value)).strip() if value is not None else ""


def shown(value):
    """What a person reads for a value, or None: the reading LabLynx.One gives a text cell."""
    if isinstance(value, list):
        return ", ".join(x for x in (_one(i) for i in value) if x) or None
    return _one(value) or None


def worked_out(records, team_names, team=None):
    """The answer, worked out record by record, with none of the platform's own code."""
    found = {}
    for rec in records:
        if team is not None and rec["team"] != team:
            continue
        meta = rec["metadata"]
        meta = json.loads(meta) if isinstance(meta, str) else (meta or {})
        groups = {str(g["id"]): g["name"] for g in (meta.get("lablynx") or {}).get("extra_fields_groups") or []}
        raw = list((meta.get("extra_fields") or {}).items())

        def place(pair):
            i, (_name, f) = pair
            g = f.get("group_id")
            return (float(g) if g is not None else 1e9, float(f["position"]) if f.get("position") is not None else i, i)

        for at, (_i, (name, f)) in enumerate(sorted(enumerate(raw), key=place)):
            e = found.setdefault(name, {"name": name, "types": {}, "groups": {}, "order": None, "records": 0, "filled": 0, "teams": {}})
            value = f.get("value")
            filled = value not in (None, "", [])
            t = e["teams"].setdefault(rec["team"], {"id": rec["team"], "name": team_names[rec["team"]], "records": 0, "filled": 0,
                                                    "choices": set(), "values": {}})
            for x in (e, t):
                x["records"] += 1
                x["filled"] += int(filled)
            kind = str(f.get("type") or "text")
            e["types"][kind] = e["types"].get(kind, 0) + 1
            group = groups.get(str(f.get("group_id")))
            if group:
                e["groups"][group] = e["groups"].get(group, 0) + 1
            gid = f.get("group_id")
            spot = [int(gid) if gid is not None else NO_GROUP, at]
            e["order"] = spot if e["order"] is None or spot < e["order"] else e["order"]
            t["choices"].update(str(o) for o in f.get("options") or [])
            text = shown(value) if filled else None
            if text is not None:
                t["values"][text] = t["values"].get(text, 0) + 1
    for e in found.values():
        teams = []
        for t in e["teams"].values():
            ranked = sorted(t["values"].items(), key=lambda kv: (-kv[1], kv[0].lower()))
            teams.append(dict(t, choices=sorted(t["choices"], key=str.lower), values=[{"value": v, "records": n} for v, n in ranked[:TOP]],
                              more_values=len(ranked) > TOP))
        e["teams"] = sorted(teams, key=lambda t: t["id"])
    return sorted(found.values(), key=lambda e: e["name"])
