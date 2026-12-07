# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The names of the extra fields of an area in EVERY team, with how many records use each: for a site administrator's
planning report (LabLynx.One's Field Rename and Merge, the report across all teams).

WHO. A site administrator, asking as themselves or through an application acting for them (in an open application session,
with the application's read permission for the kind). Nobody else: a team administrator, a member, an application's key
that names nobody, a team-scope key, a job. There is no site-wide key in this: the person's own
standing is the whole of the permission check, and a site-scope key does not stand in for it.

WHAT. Field names, the teams that use them and a count of records for each pair. NEVER a value, a choice, a type or a
record's number: the statement selects none of them, so there is nothing for a later change to leak.

RECORDED. Every successful run saves one entry in the audit chain (category read.field_names) in the same transaction as
the read: the person, the application session when there is one, the kind of record, and how many fields and teams the
answer holds. If the entry can't be saved nothing is returned."""
from .. import errors

CATEGORY = "read.field_names"
REFUSED = "The names of fields across every team are for site administrators."

_SQL = """
SELECT e.key AS name, r.team_id AS team, count(*) AS n
  FROM oap.records r
 CROSS JOIN LATERAL jsonb_object_keys(CASE WHEN jsonb_typeof(r.metadata->'extra_fields') = 'object'
                                           THEN r.metadata->'extra_fields' ELSE '{}'::jsonb END) AS e(key)
 WHERE r.kind_id = :k AND r.state = 1
 GROUP BY 1, 2
 ORDER BY 1, 2
"""


def allowed(p):
    """A site administrator as themselves (their session or their own key), or the one an application names in an open
    application session. An application acting for them holds no site administrator's power anywhere else
    (apikeys.acting_as), so this route is the one place that reads whether the person named is one; a team-scope key is
    confined to its team and never answers across teams. A site-scope key does not stand in for the person."""
    if p.job or p.site_scope:
        return False
    if p.acting:
        return bool(p.named_sysadmin) and p.only_team is None
    return bool(p.is_sysadmin)


def read(tx, p, actor, kind, audit):
    """{fields: [{name, records, teams: [{id, name, records}]}]}, and the run's audit entry saved in this transaction."""
    if not allowed(p):
        raise errors.forbidden(REFUSED)
    names = {int(t["id"]): t["name"] for t in tx.all("SELECT id, name FROM oap.teams")}
    found = {}
    for row in tx.all(_SQL, k=kind.id):
        f = found.setdefault(row["name"], {"name": row["name"], "records": 0, "teams": []})
        f["records"] += int(row["n"])
        f["teams"].append({"id": int(row["team"]), "name": names.get(int(row["team"]), "Team %d" % int(row["team"])),
                           "records": int(row["n"])})
    fields = list(found.values())
    teams = {t["id"] for f in fields for t in f["teams"]}
    audit.write(tx, actor, CATEGORY, target="report", detail={
        "route": "GET /api/v2/oap/{kind}/field-names", "kind": kind.id, "fields": len(fields), "teams": len(teams)})
    return {"fields": fields}
