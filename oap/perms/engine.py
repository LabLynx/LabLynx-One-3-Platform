# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The one permission engine: every permission decision is made here and nowhere else.

Every read and write decision and every list filter comes from the RULES table below. Each rule
has two renderings of the same condition: `py` decides one record already in memory, `sql` is a
WHERE fragment for lists. check() ORs the py forms, list_filter() ORs the sql forms, so a rule is
added or changed in one place; tests/unit/test_permissions.py proves the two agree on generated
record/person pairs. reach() deals the same sql forms into two halves, so a list can look through
each with its own index; it is a way of looking, and list_filter() still decides.

    allowed(right) = owner, while a member of the record's team
                  OR base >= 40                                   (40 every signed-in person, 50 link)
                  OR (base >= 30 AND record.team IN member_teams)
                  OR (base >= 20 AND record.team IN admin_teams)
                  OR the person, one of their teams or one of their groups is on the record's list

Writing additionally needs the record not deleted; locks are decided by write_block(). A
site-scope key (sysadmins only) reads every record; a sysadmin has no implicit record access.

A job (an application's key that names nobody, holding api:jobs.write) is not a person and none of the rules above are for
it. Its reach is the team admin's rule alone and nothing more of it: a record whose write base is 20 or above, in a team the
job serves, not deleted. A locked record stays refused, because a job never unlocks. job_reach() and job_filter() are that
rule's two renderings.

On a site that keeps teams apart (team_isolation, on unless a site administrator turns it off; D.5714) the same holds for
every team the person is not an active member of: check() and the sql renderings both start from it too.

One thing stands above the rules. A request confined to one team (Principal.only_team) reaches nothing outside it,
because the owner rule, a base of 40 or 50 and a person on a record's list ask nothing about a team, so narrowing the
person's memberships does not stop at the team's edge. check() and the sql renderings both start from it.
"""
from dataclasses import dataclass

from ..db import ident, sql_fragment

READ, WRITE, BOOK = "r", "w", "b"
_BASE_COL = {READ: "canread_base", WRITE: "canwrite_base", BOOK: "canbook_base"}
BASES = (10, 20, 30, 40, 50)
BASE_HUMAN = {10: "Only the owner", 20: "Only owner and admins", 30: "Only members of the team",
              40: "Every connected user", 50: "Anyone with the link"}


@dataclass(frozen=True)
class Rule:
    name: str
    py: object      # (principal, record, right) -> bool
    sql: object     # (alias, right) -> SQL text using the :p_* parameters from params()
    apart: bool = False     # reach() gives this rule a half of its own: it reads another table


def _base(rec, right):
    v = rec.get(_BASE_COL[right])
    return v if v is not None else 0


RULES = (
    # The owner rule asks for a current membership in the record's team (#103 R36, step 5.12, H-06): a person who has left a
    # team keeps no access to the records they own there. Their account is not touched; a record shared with them by name
    # stays shared (that is a grant of its own, recorded and shown); the team's administrators reach the record as before.
    Rule("owner",
         lambda p, r, right: r["owner_id"] == p.user_id and r["team_id"] in p.member_teams,
         lambda a, right: "(%s.owner_id = :p_uid AND %s.team_id = ANY(CAST(:p_members AS int[])))" % (a, a)),
    Rule("organization",
         lambda p, r, right: _base(r, right) >= 40,
         lambda a, right: "%s.%s >= 40" % (a, _BASE_COL[right])),
    Rule("team",
         lambda p, r, right: _base(r, right) >= 30 and r["team_id"] in p.member_teams,
         lambda a, right: "(%s.%s >= 30 AND %s.team_id = ANY(CAST(:p_members AS int[])))" % (a, _BASE_COL[right], a)),
    Rule("team admins",
         lambda p, r, right: _base(r, right) >= 20 and r["team_id"] in p.admin_teams,
         lambda a, right: "(%s.%s >= 20 AND %s.team_id = ANY(CAST(:p_admins AS int[])))" % (a, _BASE_COL[right], a)),
    Rule("named",
         lambda p, r, right: any(
             (kind == "t" and pid in p.member_teams) or (kind == "g" and pid in p.group_ids)
             or (kind == "u" and pid == p.user_id)
             for (rt, kind, pid) in (r.get("access") or ()) if rt == right),
         lambda a, right: ("EXISTS (SELECT 1 FROM oap.record_access ra WHERE ra.rid = %s.rid AND ra.access_right = '%s' "
                           "AND ((ra.principal = 't' AND ra.principal_id = ANY(CAST(:p_members AS int[]))) "
                           "OR (ra.principal = 'g' AND ra.principal_id = ANY(CAST(:p_groups AS int[]))) "
                           "OR (ra.principal = 'u' AND ra.principal_id = :p_uid)))") % (a, right),
         apart=True),
)


def params(p):
    """The parameters every sql rendering uses."""
    out = {"p_uid": p.user_id, "p_members": sorted(p.member_teams), "p_admins": sorted(p.admin_teams),
           "p_groups": sorted(p.group_ids)}
    if p.only_team is not None:
        out["p_only_team"] = p.only_team
    out["p_reviews"] = sorted(p.review_teams)
    return out


def out_of_reach(p, rec):
    """Whether this record lies outside the one team the request is confined to. To such a request it does not exist."""
    return p.only_team is not None and rec["team_id"] != p.only_team


def apart(p, rec):
    """On a site that keeps teams apart (Principal.isolated, D.5714): whether this record is of a team the person is not an
    active member of. Such a record is refused whatever its sharing base (40 every connected user, 50 anyone with the link)
    or its lists name, as 2.x refuses another team's record (403); lists leave it out (_any_of)."""
    return kept_apart(p) and rec["team_id"] not in p.member_teams


def kept_apart(p):
    """Whether this request is held to the person's own teams (D.5714): the site keeps teams apart and the request is a
    person's (in person or through an application acting for them). A site-scope key and a job (an application's own work,
    approved by a site administrator for the teams it serves; no person) are not people and keep their reach."""
    return bool(getattr(p, "isolated", False)) and not p.site_scope and not p.job


def reviews(p, rec):
    """Whether this person may open a wrong copy (#103 R104 (2)): a site administrator, or, when the lab's setting
    correction_approvers is team_admin, an administrator of the record's team. Never an application acting for
    someone, a job or a key limited to an application: a wrong copy is for the people the lab approved."""
    if p.acting or p.job or p.limit:
        return False
    return p.is_sysadmin or rec["team_id"] in p.review_teams


def check(p, rec, right=READ):
    """May principal p use `right` on this record? rec needs owner_id, team_id, the base columns,
    state, and access: a collection of (right, principal kind, principal id)."""
    if out_of_reach(p, rec) or apart(p, rec):
        return False
    if rec.get("wrong_copy") and not reviews(p, rec):
        return False        # R104 (2): a corrected (wrong) copy is closed to all but the lab's reviewers
    if right == READ and p.site_scope:
        return True
    if right != READ and rec.get("state") == 3:
        return False
    return any(rule.py(p, rec, right) for rule in RULES)


ALIASES = frozenset(("r", "t", "o"))
RIGHTS = frozenset((READ, WRITE, BOOK))


@sql_fragment
def list_filter(p, right=READ, alias="r"):
    """(SQL condition, params) selecting exactly the records check() allows."""
    table = ident(alias, ALIASES)
    right = ident(right, RIGHTS)
    if right == READ and p.site_scope:
        return "TRUE", {}
    if right == READ:
        return _any_of(p, RULES, table, right), params(p)
    return "(" + table + ".state <> 3 AND " + _any_of(p, RULES, table, right) + ")", params(p)


@sql_fragment
def _right_copy(p, alias):
    """reviews()'s condition in sql (R104 (2)): the records that are not a wrong copy (no approved correction), and a wrong
    copy too for a reviewer. The alias comes through db.ident."""
    a = ident(alias, ALIASES)
    plain = "NOT EXISTS (SELECT 1 FROM oap.corrections wc WHERE wc.rid = " + a + ".rid AND wc.status = 'approved')"
    if p.acting or p.job or p.limit:
        return plain
    if p.is_sysadmin:
        return "TRUE"
    if p.review_teams:
        return "(" + plain + " OR " + a + ".team_id = ANY(CAST(:p_reviews AS int[])))"
    return plain


@sql_fragment
def _any_of(p, rules, alias, right):
    """The sql renderings of these rules, ORed, inside the one team when p is confined to one. Its callers pass the alias
    and the right through db.ident."""
    rendered = "(" + " OR ".join(rule.sql(alias, right) for rule in rules) + ")"
    rendered = "(" + _right_copy(p, alias) + " AND " + rendered + ")"
    if kept_apart(p):      # D.5714: nothing outside the person's own teams
        rendered = "(" + alias + ".team_id = ANY(CAST(:p_members AS int[])) AND " + rendered + ")"
    if p.only_team is None:
        return rendered
    return "(" + alias + ".team_id = :p_only_team AND " + rendered + ")"


@sql_fragment
def reach(p, right=READ):
    """((SQL condition, ...), params): the rule as separate halves on the alias r, which together select exactly what
    list_filter() selects. An OR across the record's own columns and another table leaves the database nothing to do but
    pass over every record; apart, each half has an index to start from. Every rule falls in a half: the record's own
    columns unless the rule says it stands apart."""
    right = ident(right, RIGHTS)
    if right == READ and p.site_scope:
        return ("TRUE",), {}
    together = tuple(rule for rule in RULES if not rule.apart)
    apart = tuple(rule for rule in RULES if rule.apart)
    if right == READ:
        return (_any_of(p, together, "r", right), _any_of(p, apart, "r", right)), params(p)
    return ("(r.state <> 3 AND " + _any_of(p, together, "r", right) + ")", "(r.state <> 3 AND " + _any_of(p, apart, "r", right) + ")"), params(p)


JOB_BASE = 20


def job_reach(p, rec):
    """May this job change this record? Its team is already known to be one the job serves: see out_of_reach."""
    return rec["canwrite_base"] >= JOB_BASE and rec["state"] != 3 and not rec.get("wrong_copy")


@sql_fragment
def job_filter(p):
    """(SQL condition, params) selecting exactly the records job_reach() allows, on the alias r."""
    if p.only_team is None:
        return "(r.canwrite_base >= %d AND r.state <> 3 AND NOT EXISTS (SELECT 1 FROM oap.corrections wc WHERE wc.rid = r.rid AND wc.status = 'approved'))" % JOB_BASE, {}
    return "(r.team_id = :p_only_team AND r.canwrite_base >= %d AND r.state <> 3 AND NOT EXISTS (SELECT 1 FROM oap.corrections wc WHERE wc.rid = r.rid AND wc.status = 'approved'))" % JOB_BASE, {"p_only_team": p.only_team}


def write_block(p, rec, unlocking=False):
    """Why a permitted writer still may not write now: None, or (status, message).

    A locked record refuses writes (423), except unlocking by the person who locked it, its owner
    or an admin of its team.
    """
    if rec.get("locked"):
        if unlocking and (rec.get("locked_by") == p.user_id or rec["owner_id"] == p.user_id
                          or rec["team_id"] in p.admin_teams) and rec["team_id"] in p.member_teams:
            return None
        return (423, "This entry is locked.")
    return None


def readable_or_raise(p, rec, errors):
    """404 when the record does not exist; 403, in 2.x's words, when it exists and the caller may not read it, as
    2.x answers (decided 2026-11-10: match 2.x). A request confined to
    one team is the exception: to it a record of another team does not exist, so it gets the 404."""
    if rec is None or out_of_reach(p, rec):
        raise errors.not_found()
    if not check(p, rec, READ):
        raise errors.not_allowed()
