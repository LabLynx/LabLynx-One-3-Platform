# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""What a limited API key may do, decided on every call before a route runs.

A key with a row in oap.key_limits is the Host's, one application's or one unit's. Everything is refused unless this
file says otherwise, so a route added tomorrow is closed to these keys until someone opens it here.

  The Host's key: read the record and report back, and answer an administrator's requests to LabLynx's package store,
  on the routes in HOST_ROUTES, and nothing else.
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
  decides whether the ticket is that application's. So may a unit's key whose kind declares act-for (its scope is team),
  for a person in its own team: the application's service hands the ticket to its team's unit. No
  other kind of key reaches it.
  A key alone also reaches the routes in ALONE, each with the permission it names there, and nothing marks them for a
  person: an application's events, uploads, query, change feed and session, and two of a site administrator's routes,
  mail and a team's purge, where api:mail.write and api:team_purge.write stand in for the site administrator on that
  route alone (stands_in). Reading a record's uploads needs api:uploads.read and the read permission of the record's kind.
  The routes that run the package system (PACKAGE_SYSTEM) stay closed to every application's key, whatever it holds.
  A package may ask for a site-wide key (key:site-wide, approved with it, read from the approval on every call). Alone,
  such a key also reads records, on the routes open to a person's reads, with the read permission of their kind, as a
  team admin of every team reads them (a base of 20 or above), and the users routes with api:users.read and api:users.write
  and the team routes with api:teams.write. Without it, a key alone reads no record, as before.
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
                         ("POST", "/api/v2/oap/reports"), ("GET", "/api/v2/oap/reported"),
                         ("GET", "/api/v2/oap/files-check"),       # a site administrator's request to check files
                         # What an administrator asked of LabLynx's package store, and the Host's answers
                         ("GET", "/api/v2/oap/store/requests"), ("POST", "/api/v2/oap/store/requests/{request_id}/listing"),
                         ("POST", "/api/v2/oap/store/requests/{request_id}/refusal"),
                         ("POST", "/api/v2/oap/store/requests/{request_id}/package"),
                         # its own daily read of the store, and its fetch of a version LabLynx sent (#111 R74 (2))
                         ("POST", "/api/v2/oap/store/host-requests"),
                         # a later sealed record: the Host reads it and reports its check (#103 R115 (3), #111 R67 (1) (c))
                         ("GET", "/api/v2/oap/sealed-records"), ("POST", "/api/v2/oap/sealed-records/{record_id}/check"),
                         # and the checked list of the two sealed records (#111 R4, R67 (1) (c), R73 (4))
                         ("PUT", "/api/v2/oap/sealed-records/checked-list")))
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
UPLOADS = "api:uploads.read"
SITE_WIDE = "key:site-wide"
# What a key alone reaches by a permission, each route as the router names it. A route not here stays closed to it.
ALONE = {("GET", "/api/v2/events"): "api:events.read", ("GET", "/api/v2/event/{event_id}"): "api:events.read",
         ("POST", "/api/v2/events/{item_id}"): "api:events.write", ("PATCH", "/api/v2/event/{event_id}"): "api:events.write",
         ("DELETE", "/api/v2/event/{event_id}"): "api:events.write",
         ("GET", "/api/v2/{kind:kind}/{rec_id}/uploads"): UPLOADS, ("GET", "/api/v2/{kind:kind}/{rec_id}/uploads/{upload_id}"): UPLOADS,
         QUERY_ROUTE: "api:query.read", ("GET", "/api/v2/oap/changes"): "api:changes.read", ("GET", "/api/v2/oap/session"): "api:session.read",
         ("POST", "/api/v2/oap/mail"): "api:mail.write", ("POST", "/api/v2/oap/teams/{team_id}/purge"): "api:team_purge.write"}
# What a site-wide key alone reaches beyond ALONE: people and teams, which otherwise count only for a person.
SITE_WIDE_ALONE = {("GET", "/api/v2/users"): "api:users.read", ("GET", "/api/v2/users/{user}"): "api:users.read",
                   ("POST", "/api/v2/users"): "api:users.write", ("POST", "/api/v2/teams"): "api:teams.write"}
# The permissions that stand in for a site administrator, on their own route alone.
STANDS_IN = frozenset(("api:mail.write", "api:team_purge.write", "api:users.read", "api:users.write", "api:teams.write"))
# No application's key reaches these, whatever it holds: no application approves, installs or reports on itself, or makes a key.
PACKAGE_SYSTEM = ("/api/v2/oap/packages", "/api/v2/oap/wanted", "/api/v2/oap/reports", "/api/v2/oap/reported", "/api/v2/oap/host",
                  "/api/v2/oap/outside-addresses", "/api/v2/oap/unit-ceilings", "/api/v2/oap/unit-sharing",
                  "/api/v2/oap/application-keys", "/api/v2/oap/apikeys", "/api/v2/apikeys", "/api/v2/oap/sealed-records")
JOBS = "api:jobs.write"
# The application's own key asks for its own units here, whatever it holds. The routes decide that it is its own; no
# unit's key reaches them, and they change no version, kind, ceiling or address.
UNITS_ROUTES = frozenset((("GET", "/api/v2/oap/units"), ("PUT", "/api/v2/oap/units/{unit_kind}/{name}"), ("DELETE", "/api/v2/oap/units/{unit_kind}/{name}")))
NOT_APPROVED = "This application's approved permissions do not cover that."
CLOSED_TO_ACTING = "This route is not open to a request made for a person."
BY_WHAT_IT_ASKS = "the query says what it needs"
REQUESTS = "the kind the requests are on says what it needs"
ACTING = "acting:"
# 3.0.3 shared app storage (D.5805, R3): the routes under /api/v2/apps/{app}/collections/{collection}. An application's key
# reaches them only for its own app and only with storage:<collection>:read (GET) or :write (anything else) in force;
# appstore/store.py checks the same again, with the team, on every call.
STORE_PREFIX = "/api/v2/apps/{app}/collections/{collection}/"
STORE = "the app and collection the path names say what it needs"


def store_permission(request):
    """The storage permission a request on an app storage route needs, or None when it is not one."""
    route = getattr(request.scope.get("route"), "path", None)
    if route is None or not route.startswith(STORE_PREFIX):
        return None
    what = "read" if request.method == "GET" else "write"
    return "storage:%s:%s" % (request.path_params.get("collection", ""), what)


def _store_holds(request, limit, have):
    needed = store_permission(request)
    return needed is not None and request.path_params.get("app") == limit.get("app") and needed in have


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
    if parts[0] == "oap" and len(parts) == 4 and parts[1] == "teams" and parts[3] == "member-names":
        return "api:users.read"          # a team's member names: people's names, so the people read permission
    if parts[0] == "oap" and parts[1:] == ["team-apps"]:
        return "api:site.read"           # #64 LVF6t: the app lists of the person's own teams: site settings, as /info is
    if parts[0] == "oap" and parts[1:] == ["request_actions"]:
        return REQUESTS                  # signing requests: the read permission of the kind it asks about
    if parts[0] == "oap":
        # the query, and the recording of a server's copy (#103 R107 (10)), need the read permission of each kind they name
        return BY_WHAT_IT_ASKS if parts[1:] in (["query"], ["access-records"]) else \
            own_kind_read(parts[1] if len(parts) > 1 else "")
    return "api:%s.read" % READ_SEGMENTS[parts[0]] if parts[0] in READ_SEGMENTS else None


def held(tx, app):
    """The permissions in force for an application: approved for it, and asked for by what the record names."""
    return {r["permission"] for r in tx.all(
        "SELECT a.permission FROM oap.app_permissions a JOIN oap.wanted w ON w.app = a.app "
        "JOIN oap.packages p ON p.id = w.package_id "
        "WHERE a.app = :a AND a.permission NOT LIKE :k AND p.manifest->'permissions' ? a.permission", a=app, k=ACTING + "%")}


def asks_held(tx, app):
    """What else is in force for an application: approved for it, and asked by the package the record names (manifest.asks)."""
    from . import manifest
    row = tx.one("SELECT p.manifest FROM oap.wanted w JOIN oap.packages p ON p.id = w.package_id WHERE w.app = :a", a=app)
    if row is None:
        return set()
    approved = {r["permission"] for r in tx.all("SELECT permission FROM oap.app_permissions WHERE app = :a AND permission NOT LIKE 'api:%' "
                                                "AND permission NOT LIKE 'storage:%' AND permission NOT LIKE :k", a=app, k=ACTING + "%")}
    return approved & set(manifest.asks(row["manifest"]))


def runs_the_package_system(route):
    """Whether a route, as the router names it, is one that runs the package system."""
    return any(route == p or route.startswith(p + "/") for p in PACKAGE_SYSTEM)


def _alone(request, route, have, site_wide, all_teams):
    """What a key alone holds on this route, as Principal fields, or None when it holds nothing here."""
    method = request.method
    needed = ALONE.get((method, route)) or (SITE_WIDE_ALONE.get((method, route)) if site_wide else None)
    reading = method == "GET" or (method, route) == QUERY_ROUTE
    if needed is None and site_wide and method == "GET" and getattr(getattr(request.scope.get("route"), "endpoint", None), "oap_acts_for", False):
        needed = acting_permission_for(method, request.url.path, reading=True)
        if needed not in {own_kind_read(k) for k in OWN_KIND_SEGMENTS}:
            needed = None
    if needed is None or needed not in have:
        return None
    if needed == UPLOADS and acting_permission_for("GET", request.url.path, reading=True) not in have:
        return None             # a record's uploads need the read permission of the record's kind too
    out = {"held": frozenset(have), "stands_in": frozenset((needed,)) & STANDS_IN}
    if site_wide and reading:
        out["admin_teams"] = all_teams()       # a team admin's read in every team: a base of 20 or above, and nothing more
        out["isolated"] = False                # a site administrator approved this key's reads across teams (D.5714 keeps it)
    return out


def held_for_a_person(tx, app):
    """The permissions in force when this application's key names a person. With no package on the record, they are what a
    site administrator approved when making the key. A package only uploaded changes nothing until it is wanted."""
    if tx.val("SELECT 1 FROM oap.wanted WHERE app = :a", a=app) is not None:
        return held(tx, app)
    return {r["permission"][len(ACTING):] for r in tx.all("SELECT permission FROM oap.app_permissions WHERE app = :a AND permission LIKE :k",
                                                          a=app, k=ACTING + "%")}


def may_name_someone(limit):
    """Whether a credential may name a person at all: an application's key that a site administrator gave a scope, or a
    unit's key whose kind declared act-for and was approved, in its own team alone."""
    if not limit:
        return False
    if limit["role"] == "unit":
        return limit.get("act_for_scope") == "team"
    return limit["role"] == "application" and limit.get("act_for_scope") in ("team", "site")


def unit_kind(tx, limit):
    """The declared kind of the unit a unit's key belongs to, from the package the record names, or None."""
    row = tx.one("SELECT u.kind, p.manifest FROM oap.units u JOIN oap.wanted w ON w.app = u.app JOIN oap.packages p ON p.id = w.package_id "
                 "WHERE u.app = :a AND u.name = :n AND u.state <> 'removed'", a=limit["app"], n=limit.get("unit"))
    if row is None:
        return None
    from . import manifest
    return manifest.unit_kinds(row["manifest"]).get(row["kind"])


def _a_unit(request, pool, limit, team_id):
    """What a unit's key holds: the application's approved permissions, never a site-wide key, a job's reach only where
    its kind declares jobs, and everything bound to the key's own team. It reaches a job's routes and its team's reads, and
    nothing a key alone reaches beyond them, because those are not bound to a team."""
    route = getattr(request.scope.get("route"), "path", None)
    if route is None or runs_the_package_system(route) or (request.method, route) in UNITS_ROUTES:
        raise errors.forbidden(NOT_APPROVED)
    with pool.tx(readonly=True) as tx:
        have, kind = held(tx, limit["app"]), unit_kind(tx, limit)
    if kind is None:
        raise errors.forbidden("This unit is not running on this installation.")
    if (request.method, route) == TICKET_ROUTE:
        # A unit redeems a ticket only to act for the person in its own team: its kind declares act-for, its key carries
        # it, and the application holds api:identity.read. The route decides whether the ticket is its application's and
        # whether the person is in the key's team.
        if (kind.get("key") or {}).get("act_for") != "team" or limit.get("act_for_scope") != "team":
            raise errors.forbidden("This unit's kind does not act for a person, so it cannot redeem a ticket.")
        if IDENTITY not in have:
            raise errors.forbidden(NOT_APPROVED)
        return {}
    if not (kind.get("key") or {}).get("jobs"):
        have = have - {JOBS}
    job = _a_job(request, dict(limit, act_for_scope="team"), have, team_id)
    if job:
        return job
    if (request.method, route) in TEAM_READS and "api:teams.read" in have \
            and request.path_params.get("team", "current") in ("current", str(team_id)) and route != "/api/v2/teams":
        return {"reads_teams": True}
    raise errors.forbidden(NOT_APPROVED)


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
    if limit["role"] == "unit":
        return _a_unit(request, pool, limit, team_id)
    if limit["role"] == "application":
        route = getattr(request.scope.get("route"), "path", None)
        if route is None or runs_the_package_system(route):
            raise errors.forbidden(NOT_APPROVED)
        if (request.method, route) in UNITS_ROUTES:
            return {}
        with pool.tx(readonly=True) as tx:
            # With a package on the record, what it asks and an administrator approved. With none (an installation with
            # no Host, such as the 3.x demo, gives its application its key by POST /application-keys), what the site
            # administrator approved when making the key: the same rule as acting (held_for_a_person), so the key that
            # may act for people may also redeem their tickets and do its jobs, and nothing more (6.0 review).
            have, more = held_for_a_person(tx, limit["app"]), asks_held(tx, limit["app"])
        job = _a_job(request, limit, have, team_id)
        if job:
            return job
        if store_permission(request) is not None:
            if _store_holds(request, limit, have):
                return {"held": frozenset(have)}
            raise errors.forbidden(NOT_APPROVED)

        def all_teams():
            with pool.tx(readonly=True) as tx:
                return frozenset(r["id"] for r in tx.all("SELECT id FROM oap.teams"))
        alone = _alone(request, route, have, SITE_WIDE in more, all_teams)
        if alone:
            return alone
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
    if store_permission(request) is not None:
        with pool.tx(readonly=True) as tx:
            have = held_for_a_person(tx, limit["app"])
        if _store_holds(request, limit, have):
            return frozenset(have)
        raise errors.forbidden(NOT_APPROVED)
    needed = acting_permission_for(request.method, request.url.path, reading)
    if needed:
        with pool.tx(readonly=True) as tx:
            have = held_for_a_person(tx, limit["app"])
        if needed == REQUESTS:
            # The requests on records of the kind asked about; with no kind named, on both
            kind = request.query_params.get("kind")
            needed_all = {"experiments": {"api:entries.read"}, "items": {"api:items.read"}}.get(  # kinds as the Compatibility API names them
                kind, {"api:entries.read", "api:items.read"})
            if needed_all <= set(have):
                return frozenset(have)
            raise errors.forbidden(NOT_APPROVED)
        if needed == BY_WHAT_IT_ASKS or needed in have:
            return frozenset(have)
    raise errors.forbidden(NOT_APPROVED)
