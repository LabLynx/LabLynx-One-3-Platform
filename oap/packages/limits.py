# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""What a limited API key may do, decided on every call before a route runs.

A key with a row in oap.key_limits is the Host's or one application's. Everything is refused unless this
file says otherwise, so a route added tomorrow is closed to these keys until someone opens it here.

  The Host's key: read the record and report back, on the routes in HOST_ROUTES, and nothing else.
  An application's key naming nobody: the ticket route, the team reads and a job's routes, and nothing else, so a
  stolen key reads, changes and removes no record. A permission counts while it is approved for the
  application AND asked for by the package the record names. An update that gains a permission gets nothing until
  the new approval, and one that drops a permission loses it. api:<kind>.read and api:<kind>.write reach records
  only for a person (acting_permission_for) or a job.
  api:teams.read covers TEAM_READS, the team lists a job reads when no person is signed in; a key with scope team reads
  only its own team on the routes that name one.
  api:jobs.write opens a job's reach, on the routes marked for jobs alone, along with the route's own permission. What a
  job may change or read is held where a record is changed and in the query, by the permission engine's job rule.
  An application's key may also redeem a ticket for who is signed in, while it holds api:identity.read. The route
  decides whether the ticket is that application's. No other kind of key reaches it.
  An application's key with a scope (act_for_scope) may also name a person. That is decided in api/deps.py and
  auth/apikeys.py and is not a permission: a scope gives the key nothing when it names nobody.
  A request that names a person also needs its route's permission, by acting_permission_for: what it reads, or what it
  writes. An application on the
  record holds what held() says. One with no package on the record holds what a site administrator approved when making
  the key, and that counts only here, so naming nobody such a key still has nothing. Those rows are named with ACTING in
  front, which no package's permission can match, so they are never a package's approval: nothing else here or in the
  record reads them.
"""
from .. import errors

HOST_ROUTES = frozenset((("GET", "/api/v2/oap/packages"), ("GET", "/api/v2/oap/packages/{package_id}"),
                         ("GET", "/api/v2/oap/packages/{package_id}/archive"), ("GET", "/api/v2/oap/wanted"),
                         ("POST", "/api/v2/oap/reports"), ("GET", "/api/v2/oap/reported")))
TICKET_ROUTE = ("POST", "/api/v2/oap/application-tickets/redeem")
IDENTITY = "api:identity.read"
# oap-vocabulary: begin record-kind - the stored kind code, which waits on Charter 7.3
ACTING_SEGMENTS = {"experiments": "entries", "items": "items", "experiments_templates": "templates", "items_types": "templates", "teams": "teams"}
READ_SEGMENTS = {**ACTING_SEGMENTS, "users": "users", "info": "site", "events": "items"}
# oap-vocabulary: end
OWN_KIND_SEGMENTS = {"entries": "entries", "items": "items", "entries_templates": "templates", "items_types": "templates"}
TEAM_READS = frozenset((("GET", "/api/v2/teams"), ("GET", "/api/v2/teams/{team}"), ("GET", "/api/v2/teams/{team}/{lookup:lookup}"),
                        ("GET", "/api/v2/teams/{team}/{lookup:lookup}/{lookup_id}"), ("GET", "/api/v2/teams/{team}/teamgroups")))
QUERY_ROUTE = ("POST", "/api/v2/oap/query")
JOBS = "api:jobs.write"
NOT_APPROVED = "This application's approved permissions do not cover that."
CLOSED_TO_ACTING = "This route is not open to a request made for a person."
BY_WHAT_IT_ASKS = "the query says what it needs"
ACTING = "acting:"


def own_kind_read(name):
    """The read permission of a record kind by the platform's own name, or None."""
    return "api:%s.read" % OWN_KIND_SEGMENTS[name] if name in OWN_KIND_SEGMENTS else None


def acting_permission_for(method, path, reading=False):
    """The permission a request that names a person needs, or None. Only routes marked open to acting get this far, so a
    write on /teams here is a list of statuses or categories. Naming nobody, an application's key reaches none of these. A read needs the read permission even when it is
    a POST, and the query's permission depends on what it asks, so the query works that out."""
    _, marker, rest = path.partition("/api/v2/")
    parts = rest.split("/") if marker else [""]
    if not reading:
        kind = ACTING_SEGMENTS.get(parts[0]) if method != "GET" else None
        return "api:%s.write" % kind if kind else None
    if parts[0] == "oap":
        return BY_WHAT_IT_ASKS if parts[1:] == ["query"] else own_kind_read(parts[1] if len(parts) > 1 else "")
    return "api:%s.read" % READ_SEGMENTS[parts[0]] if parts[0] in READ_SEGMENTS else None


def held(tx, app):
    """The permissions in force for an application: approved for it, and asked for by what the record names."""
    return {r["permission"] for r in tx.all(
        "SELECT a.permission FROM oap.app_permissions a JOIN oap.wanted w ON w.app = a.app "
        "JOIN oap.packages p ON p.id = w.package_id "
        "WHERE a.app = :a AND a.permission NOT LIKE :k AND p.manifest->'permissions' ? a.permission", a=app, k=ACTING + "%")}


def held_for_a_person(tx, app):
    """The permissions in force when this application's key names a person. With no package on the record, they are what a
    site administrator approved when making the key. A package only uploaded changes nothing until it is wanted."""
    if tx.val("SELECT 1 FROM oap.wanted WHERE app = :a", a=app) is not None:
        return held(tx, app)
    return {r["permission"][len(ACTING):] for r in tx.all("SELECT permission FROM oap.app_permissions WHERE app = :a AND permission LIKE :k",
                                                          a=app, k=ACTING + "%")}


def may_name_someone(limit):
    """Whether a credential may name a person at all: an application's key that a site administrator gave a scope."""
    return bool(limit) and limit["role"] == "application" and limit.get("act_for_scope") in ("team", "site")


def _a_job(request, limit, have, team_id):
    """What a job's request holds, or None when this is not one: api:jobs.write in force, on a route marked for jobs, with
    the route's own permission. The query's depends on what it asks, so the query decides."""
    if JOBS not in have or not getattr(getattr(request.scope.get("route"), "endpoint", None), "oap_job", False):
        return None
    if (request.method, getattr(request.scope.get("route"), "path", None)) != QUERY_ROUTE and acting_permission_for(request.method, request.url.path) not in have:
        return None
    return {"job": True, "held": frozenset(have), "only_team": team_id if limit.get("act_for_scope") == "team" else None}


def enforce(request, pool, limit, team_id=None):
    """Refuses a limited key anything it is not allowed. limit is the Principal's: {role, app, act_for_scope}, and team_id
    is the team the key belongs to. Answers what the request holds beyond the key's account, as Principal fields."""
    if limit["role"] == "host":
        route = getattr(request.scope.get("route"), "path", None)
        if (request.method, route) not in HOST_ROUTES:
            raise errors.forbidden("LabLynx OAP Host's key can only read the record and report back.")
        return {}
    if limit["role"] == "application":
        route = getattr(request.scope.get("route"), "path", None)
        with pool.tx(readonly=True) as tx:
            have = held(tx, limit["app"])
        job = _a_job(request, limit, have, team_id)
        if job:
            return job
        team_read = (request.method, route) in TEAM_READS
        needed = IDENTITY if (request.method, route) == TICKET_ROUTE else "api:teams.read" if team_read else None
        if team_read and limit.get("act_for_scope") == "team" and request.path_params.get("team", "current") not in ("current", str(team_id)):
            needed = None
        if needed in have:
            # A team-scope key is pinned to its own team above, so on a route naming a team that is all it reads. Its
            # account sits in no team, so its list of teams is a person's with no seat: none.
            return {"reads_teams": True} if team_read and (limit.get("act_for_scope") != "team" or route != "/api/v2/teams") else {}
        raise errors.forbidden(NOT_APPROVED)
    raise errors.forbidden("That key is not allowed to do that.")


def enforce_acting(request, pool, limit, reading=False):
    """Refuses a request that names a person what its application may not do, and answers what it holds. It looks at no
    person, so the refusal is the same whoever is named."""
    needed = acting_permission_for(request.method, request.url.path, reading)
    if needed:
        with pool.tx(readonly=True) as tx:
            have = held_for_a_person(tx, limit["app"])
        if needed == BY_WHAT_IT_ASKS or needed in have:
            return frozenset(have)
    raise errors.forbidden(NOT_APPROVED)
