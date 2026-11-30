# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Record identifiers: three generic capabilities an application builds on (migration 0018).

  A UNIQUE, RETIRE-FOREVER RECORD IDENTIFIER. Every identifier ever given is in oap.record_identifiers, held by its
  record or retired. No value is given twice, whatever its case: not by a rule, not by a change, not by any client. A
  value whose record is deleted stays with that record, so it is never given to another one, and a restored record
  keeps it. A value a record's older numeric custom_id already carries counts as taken too.

  NUMBERED SEQUENCES, GIVEN OUT ATOMICALLY. oap.sequences holds named counters; next_value() takes one with a single
  statement, so two transactions never take the same value.

  A CHANGE THAT NEEDS A REASON. Once given, an identifier changes only through change(): an administrator of the
  record's team or a site administrator, with a written reason. The old value is retired. The given value and every
  change are audit rows (record.identifier), with who, when, the old value, the new one and the reason, so the record's
  history shows them.

HOW A RULE GIVES ONE. A site administrator sets the installation's sequence scope (site setting identifier_scope):
'off' (the default: no rule gives anything), 'team' (each team its own sequence) or 'site' (one sequence for every
team with a rule). A team administrator stores the team's rule: an ordered list of parts joined by a separator,

    text       {"type": "text", "value": "RD", "label": "..."}        fixed text; label is the application's own note
    year       {"type": "year", "digits": 4 | 2}                       the creation date's year, in the site's zone
    link       {"type": "link", "kind": "entries" | "items", "category": id, "width": n, "missing": "NA"}
               the number of the record of that kind and category linked when the new one is created, or `missing`
    sequence   {"type": "sequence", "width": n}                        the sequence's value, zero-padded

and a derived suffix: a record created under another one (create's `identifier_parent`) takes that record's identifier,
the derived separator and a per-parent sequence of the derived width. Exactly one sequence part; the year and the link
at most once. With the year in the rule the sequence is kept per year; without it, it never starts again. Templates get
none. A rule changes only what is given after it is stored.

Charter 7.1: the platform's words only. What the parts mean to an application is the application's.

SITE SCOPE AND THE YEAR. With the scope 'site', every team whose rule has the year shares one sequence kept per year,
and every team whose rule has no year shares one sequence that never starts again.
"""
import re

from .. import errors, timefmt
from ..audit import writer as audit
from ..perms import engine
from . import kinds as K

SCOPES = ("off", "team", "site")
SEPARATORS = ("-", ".", "/", "_", "")
PART_TYPES = ("text", "year", "link", "sequence")
TEXT_RE = re.compile(r"^[A-Za-z0-9]+$")
VALUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,119}$")
SEQUENCE_NAME_RE = re.compile(r"^[a-z][a-z0-9_.:-]{0,79}$")
RESERVED = "rid:"                   # the rules' own sequences: never taken through the sequence route
MOST_SKIPS = 100000                 # values a rule may pass over because they are taken, before it gives up
REASON_MIN = 3


# ------------------------------------------------------------------------------------------ sequences
def next_value(tx, name, start=1):
    """The next value of the sequence `name`: `start` the first time, one more each time after, never below `start`."""
    start = max(1, int(start or 1))
    return tx.val("INSERT INTO oap.sequences (name, value) VALUES (:n, :s) "
                  "ON CONFLICT (name) DO UPDATE SET value = GREATEST(oap.sequences.value + 1, :s), "
                  "updated_at = clock_timestamp() RETURNING value", n=name, s=start)


def take_next(tx, p, actor, name):
    """POST /api/v2/oap/sequences/{name}/next: a site administrator's (or an application's) own named sequence."""
    if not (p.is_sysadmin or (p.limit and p.limit.get("role") == "application")):
        raise errors.forbidden("Only a site administrator or an application takes a value of a named sequence.")
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")
    if not SEQUENCE_NAME_RE.match(name or "") or name.startswith(RESERVED):
        raise errors.bad("Incorrect value for name: lower-case letters, digits and . _ : -, not starting with %s" % RESERVED)
    v = next_value(tx, name)
    audit.write(tx, actor, "sequence.next", target=name, new=str(v))
    return {"name": name, "value": v}


# ------------------------------------------------------------------------------------------ settings
def scope(tx):
    v = tx.val("SELECT value FROM oap.site_config WHERE name = 'identifier_scope' AND NOT is_secret")
    return v if v in SCOPES else "off"


def read_scope(tx, p):
    out = {"scope": scope(tx)}
    if p.is_sysadmin:
        out["teams"] = [{"team": r["team_id"], "name": r["name"], "on": bool((r["rule"] or {}).get("on")),
                         "made_at": timefmt.out(r["made_at"])}
                        for r in tx.all("SELECT ir.team_id, ir.rule, ir.made_at, t.name FROM oap.identifier_rules ir "
                                        "JOIN oap.teams t ON t.id = ir.team_id ORDER BY t.name, t.id")]
    return out


def set_scope(tx, p, actor, body):
    if not p.is_sysadmin:
        raise errors.forbidden("Only a site administrator changes the identifier scope.")
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")
    want = (body or {}).get("scope")
    if want not in SCOPES:
        raise errors.bad("Incorrect value for scope: one of %s" % ", ".join(SCOPES))
    old = scope(tx)
    if want != old:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES ('identifier_scope', :v) "
               "ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value", v=want)
        audit.write(tx, actor, "identifier.scope", target="identifier_scope", old=old, new=want)
    return read_scope(tx, p)


def _team(tx, p, team, admin):
    try:
        team = int(team)
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for team: a number")
    if tx.val("SELECT 1 FROM oap.teams WHERE id = :t", t=team) is None:
        raise errors.not_found("No team with that id")
    if admin and not (p.is_sysadmin or team in p.admin_teams):
        raise errors.forbidden("Only an administrator of that team or a site administrator changes its identifier rule.")
    if not admin and not (p.is_sysadmin or team in p.member_teams):
        raise errors.forbidden("You are not a member of that team.")
    return team


def read_rule(tx, p, team):
    team = _team(tx, p, team, admin=False)
    row = tx.one("SELECT rule, made_at, made_by FROM oap.identifier_rules WHERE team_id = :t", t=team)
    sc = scope(tx)
    rule = row["rule"] if row else None
    return {"team": team, "scope": sc, "rule": rule, "active": bool(rule and rule.get("on") and sc != "off"),
            "made_at": timefmt.out(row["made_at"]) if row else None, "made_by": row["made_by"] if row else None,
            "can_change": bool(p.is_sysadmin or team in p.admin_teams)}


def _clean_rule(tx, team, rule):
    if not isinstance(rule, dict):
        raise errors.bad("Incorrect value for rule: an object")
    parts = rule.get("parts")
    if not isinstance(parts, list) or not parts or len(parts) > 12:
        raise errors.bad("Incorrect value for parts: a list of 1 to 12 parts")
    sep = rule.get("separator", "-")
    if sep not in SEPARATORS:
        raise errors.bad("Incorrect value for separator: one of - . / _ or none")
    out_parts, seen = [], {}
    for i, part in enumerate(parts, 1):
        if not isinstance(part, dict) or part.get("type") not in PART_TYPES:
            raise errors.bad("Part %d: type is one of %s" % (i, ", ".join(PART_TYPES)))
        t = part["type"]
        seen[t] = seen.get(t, 0) + 1
        if t != "text" and seen[t] > 1:
            raise errors.bad("Part %d: a rule has the %s once at most" % (i, t))
        if t == "text":
            v = str(part.get("value") or "").strip()
            if not TEXT_RE.match(v) or len(v) > 20:
                raise errors.bad("Part %d: text is 1 to 20 letters or digits" % i)
            label = str(part.get("label") or "")[:20]
            out_parts.append({"type": "text", "value": v, **({"label": label} if label else {})})
        elif t == "year":
            d = part.get("digits", 4)
            if d not in (2, 4, "2", "4"):
                raise errors.bad("Part %d: the year has 4 or 2 digits" % i)
            out_parts.append({"type": "year", "digits": int(d)})
        elif t == "sequence":
            out_parts.append({"type": "sequence", "width": _width(part.get("width", 4), i, 1, 9)})
        else:
            kind = part.get("kind")
            if kind not in ("entries", "items"):
                raise errors.bad("Part %d: kind is entries or items" % i)
            try:
                cat = int(part.get("category"))
            except (TypeError, ValueError):
                raise errors.bad("Part %d: category is a category's id" % i)
            k = K.own(kind)
            if tx.val("SELECT 1 FROM oap.categories WHERE lookup_group = :g AND id = :c AND team_id = :t",
                      g=k.lookup_group, c=cat, t=team) is None:
                raise errors.bad("Part %d: no such category in this team" % i)
            missing = str(part.get("missing") or "").strip()
            if not TEXT_RE.match(missing) or len(missing) > 12:
                raise errors.bad("Part %d: the text for no linked record is 1 to 12 letters or digits" % i)
            out_parts.append({"type": "link", "kind": kind, "category": cat, "width": _width(part.get("width", 4), i, 1, 9),
                              "missing": missing})
    if seen.get("sequence", 0) != 1:
        raise errors.bad("A rule has exactly one sequence part")
    derived = rule.get("derived") or {}
    if not isinstance(derived, dict):
        raise errors.bad("Incorrect value for derived: an object")
    dsep = derived.get("separator", "-")
    if dsep not in SEPARATORS:
        raise errors.bad("Incorrect value for derived separator: one of - . / _ or none")
    try:
        start = int(rule.get("start", 1))
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for start: a whole number")
    if start < 1 or start > 999999999:
        raise errors.bad("Incorrect value for start: between 1 and 999999999")
    return {"on": bool(rule.get("on", True)), "parts": out_parts, "separator": sep,
            "derived": {"separator": dsep, "width": _width(derived.get("width", 2), "derived", 1, 6)}, "start": start}


def _width(v, where, lo, hi):
    try:
        v = int(v)
    except (TypeError, ValueError):
        v = -1
    if v < lo or v > hi:
        raise errors.bad("%s: width is between %d and %d" % ("Part %s" % where if isinstance(where, int) else "The " + where + " part", lo, hi))
    return v


def _signature(rule):
    """The fixed text of a rule, in order, whatever its case: two rules with the same can give the same value."""
    return tuple(p["value"].lower() for p in rule["parts"] if p["type"] == "text")


def write_rule(tx, p, actor, team, body):
    team = _team(tx, p, team, admin=True)
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")
    if not isinstance(body, dict):
        raise errors.bad("The request body must be a JSON object")
    sc = scope(tx)
    if sc == "off":
        raise errors.OAPError(409, "Identifiers are switched off on this installation.",
                              "A site administrator sets the identifier scope to team or site first.")
    rule = _clean_rule(tx, team, body.get("rule", body))
    if rule["on"] and sc == "team":
        mine = _signature(rule)
        if not mine:
            raise errors.OAPError(422, "With a sequence for each team, this rule could give another team's values.",
                                  "Add a text part no other team uses, such as the team's code or its own prefix.")
        for other in tx.all("SELECT ir.team_id, ir.rule, t.name FROM oap.identifier_rules ir JOIN oap.teams t "
                            "ON t.id = ir.team_id WHERE ir.team_id <> :t", t=team):
            if (other["rule"] or {}).get("on") and _signature(other["rule"]) == mine:
                raise errors.OAPError(422, "With a sequence for each team, this rule could give the same values as "
                                      "the rule of team %s." % other["name"],
                                      "Add a text part no other team uses, such as the team's code or its own prefix.")
    old = tx.val("SELECT rule FROM oap.identifier_rules WHERE team_id = :t", t=team)
    tx.run("INSERT INTO oap.identifier_rules (team_id, rule, made_by) VALUES (:t, CAST(:r AS jsonb), :u) "
           "ON CONFLICT (team_id) DO UPDATE SET rule = EXCLUDED.rule, made_by = EXCLUDED.made_by, made_at = clock_timestamp()",
           t=team, r=_json(rule), u=p.user_id)
    audit.write(tx, actor, "identifier.rule", team_id=team, target="identifier_rule",
                old=_json(old) if old else None, new=_json(rule))
    return read_rule(tx, p, team)


def _json(v):
    import json
    return json.dumps(v, sort_keys=True, separators=(",", ":"))


def active_rule(tx, team_id):
    """The team's rule when it gives identifiers now, else None."""
    if scope(tx) == "off":
        return None
    rule = tx.val("SELECT rule FROM oap.identifier_rules WHERE team_id = :t", t=team_id)
    return rule if rule and rule.get("on") else None


# ------------------------------------------------------------------------------------------ giving
def held(tx, rid):
    return tx.one("SELECT value, number FROM oap.record_identifiers WHERE rid = :r AND state = 'held'", r=rid)


def taken(tx, value):
    """A value given before (held or retired), or a value an older record's numeric custom_id carries."""
    if tx.val("SELECT 1 FROM oap.record_identifiers WHERE lower(value) = lower(:v)", v=value):
        return True
    if value.isdigit() and len(value) < 10:
        return bool(tx.val("SELECT 1 FROM oap.records WHERE custom_id = :n LIMIT 1", n=int(value)))
    return False


def _render(rule, n, year, link_number):
    out = []
    for part in rule["parts"]:
        t = part["type"]
        if t == "text":
            out.append(part["value"])
        elif t == "year":
            out.append(("%04d" % year) if part["digits"] == 4 else ("%02d" % (year % 100)))
        elif t == "sequence":
            out.append(str(n).zfill(part["width"]))
        else:
            out.append(str(link_number).zfill(part["width"]) if link_number is not None else part["missing"])
    return rule["separator"].join(out)


def preview(rule, n=1, year=None, link_number=None):
    """What a rule gives for sequence value n: the same function give() uses."""
    return _render(rule, n, year or timefmt.today().year, link_number)


def peek(tx, p, team, body):
    """What the next record of the team gets under a rule (the one sent, or the stored one), without taking anything:
    the live example a rule's editor shows. The sequence and the skipping of taken values are give()'s own."""
    team = _team(tx, p, team, admin=False)
    sent = (body or {}).get("rule")
    rule = _clean_rule(tx, team, sent) if sent is not None else tx.val(
        "SELECT rule FROM oap.identifier_rules WHERE team_id = :t", t=team)
    if not rule:
        return {"team": team, "next": None, "derived": None}
    year = timefmt.today().year
    sc = scope(tx)
    name = "rid:site" if sc == "site" else "rid:team:%d" % team
    if any(part["type"] == "year" for part in rule["parts"]):
        name += ":%d" % year
    cur = tx.val("SELECT value FROM oap.sequences WHERE name = :n", n=name)
    n = max((cur or 0) + 1, int(rule.get("start", 1)))
    for _ in range(MOST_SKIPS):
        v = _render(rule, n, year, None)
        if not taken(tx, v):
            break
        n += 1
    d = rule["derived"]
    return {"team": team, "scope": sc, "next": v, "number": n,
            "derived": v + d["separator"] + "1".zfill(d["width"])}


def _link_number(tx, rule, links):
    part = next((p for p in rule["parts"] if p["type"] == "link"), None)
    if part is None:
        return None
    k = K.own(part["kind"])
    for rid in links or ():
        row = tx.one("SELECT rid, kind_id, category_id, custom_id FROM oap.records WHERE rid = :r", r=rid)
        if row and row["kind_id"] == k.id and row["category_id"] == part["category"]:
            h = held(tx, row["rid"])
            if h and h["number"] is not None:
                return h["number"]
            if row["custom_id"] is not None:
                return row["custom_id"]
    return None


def _record_row(tx, rid, value, team_id, number, user_id):
    tx.run("INSERT INTO oap.record_identifiers (value, rid, team_id, number, given_by) VALUES (:v, :r, :t, :n, :u)",
           v=value, r=rid, t=team_id, n=number, u=user_id)


def give(tx, p, actor, kind, rid, rec_id, team_id, links=(), parent_rid=None):
    """Give a new record its identifier under its team's rule, in the creating transaction. None when no rule applies."""
    if kind.is_template:
        return None
    rule = active_rule(tx, team_id)
    if rule is None:
        return None
    value = number = None
    how = {"given": "rule"}
    if parent_rid is not None:
        ph = held(tx, parent_rid)
        if ph:
            d = rule["derived"]
            for _ in range(MOST_SKIPS):
                n = next_value(tx, "rid:under:%d" % parent_rid)
                v = ph["value"] + d["separator"] + str(n).zfill(d["width"])
                if not taken(tx, v):
                    value, number = v, None
                    how = {"given": "derived", "from": ph["value"], "derived_number": n}
                    break
    if value is None:
        year = timefmt.today().year
        sc = scope(tx)
        name = "rid:site" if sc == "site" else "rid:team:%d" % team_id
        if any(part["type"] == "year" for part in rule["parts"]):
            name += ":%d" % year
        link_number = _link_number(tx, rule, links)
        for _ in range(MOST_SKIPS):
            n = next_value(tx, name, rule.get("start", 1))
            v = _render(rule, n, year, link_number)
            if not taken(tx, v):
                value, number = v, n
                how = {"given": "rule", "number": n, "sequence": name}
                break
    if value is None:
        raise errors.OAPError(409, "No free identifier was found under this team's rule.")
    _record_row(tx, rid, value, team_id, number, p.user_id)
    audit.write(tx, actor, "record.identifier", kind_id=kind.id, record_id=rec_id, rid=rid, team_id=team_id,
                target="custom_id", new=value, detail=how)
    return value


def refuse_typed(tx, team_id):
    """A team whose rule gives identifiers takes no typed or counted custom_id (a change goes through change())."""
    if active_rule(tx, team_id) is not None:
        raise errors.forbidden("This team's identifiers are given by its rule, so custom_id cannot be set here.",
                               "An administrator of the team changes one with a reason: POST /api/v2/oap/{kind}/{id}/identifier.")


# ------------------------------------------------------------------------------------------ changing
def change(tx, p, actor, kind, rec_id, body):
    from . import service as S
    from ..perms import engine
    if not isinstance(body, dict):
        raise errors.bad("The request body must be a JSON object")
    row = S.fetch(tx, p, kind, rec_id, full=False, for_update=True)
    engine.readable_or_raise(p, row, errors)
    if kind.is_template:
        raise errors.bad("A template has no identifier.")
    if not (p.is_sysadmin or row["team_id"] in p.admin_teams):
        raise errors.forbidden("Only an administrator of the record's team or a site administrator changes its identifier.")
    S._check_can_write_key(p)
    reason = " ".join(str(body.get("reason") or "").split())
    if len(reason) < REASON_MIN:
        raise errors.bad("A reason is required to change an identifier.", "Say why, in at least %d characters." % REASON_MIN)
    value = str(body.get("value") or "").strip()
    if not VALUE_RE.match(value):
        raise errors.bad("Incorrect value for value: 1 to 120 letters, digits, spaces and . _ / -, starting with a letter or digit")
    old = held(tx, row["rid"])
    old_value = old["value"] if old else (str(row["custom_id"]) if row["custom_id"] is not None else None)
    if old_value is not None and old_value.lower() == value.lower() and old:
        raise errors.bad("Nothing to change: that is the record's identifier now.")
    if taken(tx, value):
        raise errors.OAPError(409, "That identifier was given before, so it cannot be given again.",
                              "An identifier is unique on the installation and a retired one is never used again.")
    if old:
        tx.run("UPDATE oap.record_identifiers SET state = 'retired', retired_at = clock_timestamp() "
               "WHERE rid = :r AND state = 'held'", r=row["rid"])
    _record_row(tx, row["rid"], value, row["team_id"], None, p.user_id)
    audit.write(tx, actor, "record.identifier", kind_id=kind.id, record_id=row["id"], rid=row["rid"],
                team_id=row["team_id"], target="custom_id", old=old_value, new=value,
                detail={"given": "change", "reason": reason})
    S.touch(tx, p, row["rid"])
    return {"id": row["id"], "value": value, "old": old_value, "reason": reason}


def lookup(tx, p, value):
    """Whether a value is free, held or retired. Held by a deleted record counts as retired: it is never given again.

    WITHIN WHAT THE CALLER MAY READ. With the scope 'site' every team draws on one sequence, so
    the answer covers the whole site. Otherwise each team's identifiers are its own business: the answer covers only
    values given in the caller's own teams and values held by records the caller may read, and a value held elsewhere
    answers free. A site administrator, and a key with site-wide reading, always get the whole site's answer. The rule
    that no value is given twice is unchanged: a change to a value another team holds is still refused."""
    value = str(value or "").strip()
    if not value:
        raise errors.bad("Which value? Give it as value.")
    whole_site = p.is_sysadmin or p.site_scope or scope(tx) == "site"
    teams = sorted(p.member_teams if p.only_team is None else set(p.member_teams) & {p.only_team})
    cond, params = engine.list_filter(p, engine.READ, "r")
    row = tx.one("SELECT ri.state, r.state AS record_state, (ri.team_id = ANY(CAST(:my AS int[])) OR (r.rid IS NOT NULL "
                 "AND " + cond + ")) AS mine FROM oap.record_identifiers ri LEFT JOIN oap.records r ON r.rid = ri.rid "
                 "WHERE lower(ri.value) = lower(:v)", v=value, my=teams, **params)
    if row and (whole_site or row["mine"]):
        state = "retired" if row["state"] == "retired" or row["record_state"] in (3, None) else "held"
    elif row:
        state = "free"                      # held in a team the caller is not in, by a record the caller may not read
    elif value.isdigit() and len(value) < 10:
        state = "held" if tx.val("SELECT 1 FROM oap.records r WHERE r.custom_id = :n AND (CAST(:all AS boolean) OR "
                                 "r.team_id = ANY(CAST(:my AS int[])) OR " + cond + ") LIMIT 1",
                                 n=int(value), all=whole_site, my=teams, **params) else "free"
    else:
        state = "free"
    return {"value": value, "state": state}


def history(tx, p, team=None):
    """A team's given and changed identifiers, newest first, read from the audit log (team administrators, site
    administrators): what an auditor asks for."""
    if team is not None:
        team = _team(tx, p, team, admin=True)
    elif not p.is_sysadmin:
        raise errors.forbidden("Only a site administrator reads every team's identifiers.")
    rows = tx.all("SELECT a.id, a.at, a.team_id, a.kind_id, a.record_id, a.old_value, a.new_value, a.detail, "
                  "a.actor_user_id, u.firstname, u.lastname FROM oap.audit_events a "
                  "LEFT JOIN oap.users u ON u.id = a.actor_user_id WHERE a.category = 'record.identifier' "
                  "AND (CAST(:t AS int) IS NULL OR a.team_id = :t) ORDER BY a.id DESC LIMIT 1000", t=team)
    return [{"id": r["id"], "at": timefmt.out(r["at"]), "team": r["team_id"],
             "kind": K.own_name(K.BY_ID[r["kind_id"]]) if r["kind_id"] in K.BY_ID else None,
             "record": r["record_id"], "old": r["old_value"], "new": r["new_value"],
             "reason": (r["detail"] or {}).get("reason"), "how": (r["detail"] or {}).get("given"),
             "by": ("%s %s" % (r["firstname"] or "", r["lastname"] or "")).strip(), "userid": r["actor_user_id"]}
            for r in rows]
