# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Calculated Fields on LabLynx OAP: the switch, the answer a field with no number gives, and the recalculation a reader
who can't see a linked value needs (#9 R2, R25, R40, R81; #103 R117, R91 (3)).

THE SWITCH (#9 R2, R53). Site settings: calculated_fields (1, the default, or 0) is the master switch;
calculated_fields_off_teams lists the teams it is off for. A system administrator changes both through the site
configuration (CFG-02). Where it is off, LabLynx OAP works nothing out.

THE ANSWER FOR A FIELD WITH NO NUMBER (#9 R24, R25, R77; #103 R91 (3)). A calculated field is stored and answered with
value null and a state: 'not started', 'missing' (with inputs, the names of the inputs that have no value), 'no
numbers' (with left_out and entries), or 'unavailable' (#103 R117). A save that gives a field one of these states with
a number beside it is refused, so the API never gives an old number beside a state.

RECALCULATION FROM FROZEN COPIES (#103 R117; #9 R40, R81). The application works out a record's calculated fields as a
person fills it in and saves them with the record (#9 R86). A reader who can't open a linked record can't: the values
copied from it are hidden from them. So when such a reader saves a change to an input, and Calculated Fields is on for
the team, LabLynx OAP works out every result the change affects, from the record's frozen copies (the fx-used tokens),
with its own evaluator (evaluator.py), in the same save; the reader still sees only 'unavailable'. A result that needs a
linked value with no frozen copy, or whose formula can't be worked out, is left as saved, and no copy is ever added.
Nothing changes when no input changes. Results the change doesn't touch keep their saved answers (#9 R25, R28).
"""
import copy
import logging

from .. import errors
from . import evaluator as E

log = logging.getLogger("oap.calculated")


def on_for_team(tx, team_id):
    """#9 R2: the master switch, and this team not among those it is off for."""
    from ..people import config as C
    if not C.flag(tx, "calculated_fields"):
        return False
    off = str(C.value(tx, "calculated_fields_off_teams") or "")
    return str(team_id) not in {x.strip() for x in off.split(",") if x.strip()}


def check_states(meta):
    """#9 R25: a field with a state that means 'no number' carries no number; 'missing' names its inputs as a list
    of names. Anything else is refused, naming the field."""
    for name, f in E.fields_of(meta).items():
        if not isinstance(f, dict) or f.get("state") not in E.STATES:
            continue
        if f.get("value") not in (None, ""):
            raise errors.bad("Incorrect value for metadata: the field '%s' is '%s' and has no number, so its value "
                             "must be null" % (name, f["state"]))
        ins = f.get("inputs")
        if ins is not None and (not isinstance(ins, list) or not all(isinstance(x, str) for x in ins)):
            raise errors.bad("Incorrect value for metadata: the field '%s' names its missing inputs as a list of "
                             "field names" % name)


def _value(f):
    return f.get("value") if isinstance(f, dict) else f


def _deps(meta):
    """{calculated field: the fields its formula reads, its group's members and its link fields included}."""
    fields = E.fields_of(meta)
    groups = E.groups_of(meta, fields)
    out = {}
    for name, f in fields.items():
        if not E.formula_of(f):
            continue
        try:
            tok = E.read_token(f.get("description"))
            node = E.parse(tok[0], fields) if tok else None
        except E.Broken:
            continue
        if node is None:
            continue
        names = set(E.refs(node))
        if node[0] == "agg" and node[2] == "group":
            names.update(groups.get(node[3], []))
        out[name] = names
    return out


def affected(old, new):
    """The calculated fields a save's changed inputs reach, directly or through other calculated fields."""
    fo, fn = E.fields_of(old), E.fields_of(new)
    changed = {n for n in set(fo) | set(fn)
               if not E.formula_of(fn.get(n, fo.get(n))) and _value(fo.get(n)) != _value(fn.get(n))}
    if not changed:
        return set()
    deps = _deps(new)
    hit, grew = set(), True
    while grew:
        grew = False
        for name, reads in deps.items():
            if name not in hit and reads & (changed | hit):
                hit.add(name)
                grew = True
    return hit


def recalculate(tx, p, row, old, new):
    """#103 R117: the metadata to store when a reader who can't open a linked record saves a change to an input."""
    if not isinstance(old, dict) or not isinstance(new, dict):
        return new
    from . import private_links
    closed, _hidden = private_links.hidden_fields(tx, p, old)
    if not closed or not on_for_team(tx, row["team_id"]):
        return new
    todo = affected(old, new)
    if not todo:
        return new
    copies = E.frozen_copies(new)

    def linked(via, field):
        return copies.get("%s > %s" % (via, field))     # None: no frozen copy, so nothing is worked out from it
    try:
        got = E.work_out(new, entered=True, linked=linked, only=todo)
    except E.Broken:
        return new
    except Exception:                                   # noqa: BLE001 - a fault here never loses the person's save
        log.exception("calculated fields: record %s left as saved", row.get("rid"))
        return new
    out = copy.deepcopy(new)
    fields = E.fields_of(out)
    for name, r in got.items():
        if isinstance(r, E.Broken) or not isinstance(fields.get(name), dict):
            continue                                    # left as saved
        try:
            E.put(fields[name], E.answer(r))
        except E.Broken:
            continue
    return out
