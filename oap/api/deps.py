# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""What every route needs: the caller, the transaction, the read-only guard, and the CSRF rule for
cookie-authenticated writes."""
import dataclasses
import functools
import hmac
import hashlib
import re
from dataclasses import dataclass

from fastapi import Request

from . import old_names
from .. import errors, logs, ratelimit, writelock
from ..audit import access
from ..audit import writer as audit
from ..auth import address, apikeys, handoff, principal as principal_mod, sessions, signup
from ..packages import limits, tickets

WRITE_METHODS = {"POST", "PATCH", "PUT", "DELETE"}
CLOSED_UNRECORDED = "This route is closed: it has no kind of access to record (#103 R107 (9))."
A_NUMBER = re.compile(r"[0-9]+\Z")


def reads_only(endpoint):
    """Mark a route that takes a POST body only to describe what to read (the structured query, the
    batch read). Read-only mode lets such a route through; the permission engine still decides what
    the caller sees. The mark is on the route's own function, so no other route, whatever its method
    or path, can borrow it."""
    endpoint.oap_reads_only = True
    return endpoint


def _route_reads_only(request):
    route = request.scope.get("route")
    return bool(getattr(getattr(route, "endpoint", None), "oap_reads_only", False))


def acts_for(endpoint):
    """Open a route to an application's key acting for a named person. The mark is on the route's own function, so a
    route added later is closed until someone opens it here and marks act_for true on its endpoints.json entry. A route
    that signs, or that handles keys, sessions, the audit log or a site administrator's business, never carries it."""
    endpoint.oap_acts_for = True
    return endpoint


def acts_for_when(only):
    """acts_for, for a route open to acting only when this is true of the request. Otherwise it answers as a closed route."""
    def mark(endpoint):
        endpoint.oap_acting_only = only
        return acts_for(endpoint)
    return mark


def for_jobs(endpoint):
    """Open a route to a job (packages/limits.py). The mark is on the route's own function, so a route added later is closed
    until someone opens it here and marks job true on its endpoints.json entry."""
    endpoint.oap_job = True
    return endpoint


# THE INSTALLATION WRITE LOCK (#103 R115 (9)). Each route that makes a change is marked here, on its own function, as
# its endpoints.json entry is marked: 'open' (one of R115 (3)'s routes, never locked), '(3a)' (one of R115 (3a)'s, which
# works under the lock only when its check passes for the whole request) or nothing, which is 'locked'. So a route added
# later is closed under the lock until someone marks it. A read (GET, and a POST marked reads_only) is never locked.
def lock_open(endpoint):
    endpoint.oap_lock = "open"
    return endpoint


def read_only_open(endpoint):
    """A route R44 names among those read_only allows (the two sealed records' route, R115 (3)): it checks its own
    permission and changes no customer record. The mark is on the route's own function, so no other route borrows it."""
    endpoint.oap_read_only_open = True
    return endpoint


def read_only_open_when(allowed, why):
    """A route R44 allows while read_only is on for one use only: X-28, only to replace Core's or Entries' own key as R115 (3)
    says; the package routes R115 (3) marks 'open', only for the sealed packages the two sealed records list (D.4150). `allowed(request)` marks the request so the route decides that use from its body, and refuses every other use with
    read_only's own answer."""
    def mark(endpoint):
        endpoint.oap_read_only_only = (allowed, why)
        return endpoint
    return mark


def lock_open_when(allowed, why):
    """'open' for one use only (X-28's key replacement, R115 (3); the package routes, for the sealed Core, Entries and
    LabLynx OAP packages the two sealed records list). `allowed(request)` says whether this request is that use; every
    other use is locked."""
    def mark(endpoint):
        endpoint.oap_lock = "open"
        endpoint.oap_lock_only = (allowed, why)
        return endpoint
    return mark


def lock_3a(check):
    """A route of R115 (3a). While the lock is on, `check(c, body, kwargs)` decides the whole request before the route
    runs, and refuses it (raising) when it holds anything (3a) doesn't allow. While the lock is off it isn't called."""
    def mark(fn):
        @functools.wraps(fn)
        def wrapper(*a, **kw):
            c = kw.get("c")
            if c is not None and getattr(c.request.state, "write_locked", False):
                check(c, kw.get("body"), kw)
            return fn(*a, **kw)
        wrapper.oap_lock = "(3a)"
        return wrapper
    return mark


def lock_deferred(check):
    """A locked route whose refusal does something first (X-22 keeps a request to turn read_only on, R115 (8)): while the
    lock is on, `check` runs and always refuses."""
    def mark(fn):
        @functools.wraps(fn)
        def wrapper(*a, **kw):
            c = kw.get("c")
            if c is not None and getattr(c.request.state, "write_locked", False):
                check(c, kw.get("body"), kw)
                raise errors.forbidden(writelock.LOCKED_MESSAGE)
            return fn(*a, **kw)
        wrapper.oap_lock_deferred = True
        return wrapper
    return mark


def _packages_under_lock(request):
    """R115 (3): while locked, the package routes work only for sealed LabLynx Core, Entries and OAP packages at a version
    the two sealed records for the installation list (#111 R67 (1)), from the Host's checked list of them alone
    (packages/sealed_records.py). Which package a request names needs its body, so the route decides
    (applications.py _listed_under_lock) and answers every other use with the lock's own refusal."""
    request.state.packages_under_lock = True
    return True


PACKAGES_UNDER_LOCK = (_packages_under_lock, "only the sealed Core, Entries and OAP packages the Host's checked list of the "
                                             "two sealed records names; the route refuses every other use")


def _packages_under_read_only(request):
    """#103 R44: while read_only is on, the package routes R115 (3) marks 'open' work only for the sealed Core, Entries
    and OAP packages the two sealed records list, with every limit and approval there, so Core can be installed on a new
    locked, read-only LabLynx OAP (work list D.4150). Which package a request names needs its body, so the route decides
    (applications.py _listed_under_lock) and answers every other use with read_only's own refusal."""
    request.state.packages_under_read_only = True
    return True


PACKAGES_UNDER_READ_ONLY = (_packages_under_read_only, "#103 R44: only the sealed Core, Entries and OAP packages the two "
                                                       "sealed records list; the route refuses every other use with "
                                                       "read_only's answer")


def _reports_under_read_only(request):
    """#103 R44: while read_only is on, the Host-report route R115 (3) marks 'open' works only for reports about a sealed
    Core, Entries or OAP package at a version the Host's checked list of the two sealed records names, so Core's install
    report reaches a new locked, read-only LabLynx OAP (work list D.4178). Which package a report is about is in its
    body, so the route decides (applications.py report) and answers every other report with read_only's own refusal."""
    request.state.reports_under_read_only = True
    return True


REPORTS_UNDER_READ_ONLY = (_reports_under_read_only, "#103 R44: only reports about the sealed Core, Entries and OAP "
                                                     "packages the two sealed records list; the route refuses every "
                                                     "other report with read_only's answer")


def _key_replacement(request):
    """R115 (3): while the lock is on, X-28 goes on only as the key replacement of Core's or Entries' application
    key. Whether this request is one needs its body and the record, so the route decides (packages/record.py
    replace_application_key) and answers every other use with the lock's own refusal."""
    request.state.key_replacement = True
    return True


KEY_REPLACEMENT_UNDER_LOCK = (_key_replacement, "only R115 (3)'s key replacement; the route refuses every other use")
KEY_REPLACEMENT_UNDER_READ_ONLY = (_key_replacement, "#103 R44: only R115 (3)'s key replacement; the route refuses every "
                                                     "other use with read_only's answer")


def route_lock(endpoint):
    """The mark a route's function carries: 'open', '(3a)' or 'locked'."""
    return getattr(endpoint, "oap_lock", None) or "locked"


def _write_lock_refusal(request, p):
    """While the installation write lock is on (R115), every write that isn't marked open is refused, whoever calls it:
    a person's session or key, a site-scope key, an application's key acting or doing a job, an application session,
    the Host's key, a write_exempt account, a site administrator and LabLynx OAP Admin (R115 (2)). A route of (3a) goes
    on to its own check. When the lock is off and a request to turn read_only on was kept, it is applied first."""
    request.state.write_locked = False
    if request.method not in WRITE_METHODS or _route_reads_only(request):
        return
    endpoint = getattr(request.scope.get("route"), "endpoint", None)
    mark = route_lock(endpoint)
    only = getattr(endpoint, "oap_lock_only", None)
    if mark == "open" and only is None:
        return
    pool, cfg = request.app.state.pool, request.app.state.settings
    row, ev = writelock.state(pool, cfg)
    if not ev["locked"]:
        if row is not None and row["read_only_wanted"]:
            writelock.apply_wanted_read_only(pool, cfg)
        return
    if mark == "open" and only[0](request):
        return
    route = "%s %s" % (request.method, getattr(request.scope.get("route"), "path", None) or request.url.path)
    if mark == "(3a)" or getattr(endpoint, "oap_lock_deferred", False):
        request.state.write_locked = True
        request.state.write_lock_route = route
        return
    writelock.refuse(pool, row, ev, route, audit.actor_for(p, getattr(request.state, "request_id", None)))


def _route_acts_for(request):
    route = request.scope.get("route")
    endpoint = getattr(route, "endpoint", None)
    only = getattr(endpoint, "oap_acting_only", None)
    return bool(getattr(endpoint, "oap_acts_for", False)) and (only is None or only(request))


def _reading(request):
    return request.method == "GET" or _route_reads_only(request)


@dataclass
class Ctx:
    request: Request
    principal: object
    actor: object

    def disclosed(self, pairs, kind=None):
        """Name the records this answer discloses, as (kind, id) pairs where kind is a records.kinds Kind or its id, for its
        access entry (#103 R107 (2)). Called once the answer is known, before the route returns it."""
        self.request.state.disclosed = [(k.id if hasattr(k, "id") else int(k), int(i)) for k, i in pairs]

    def counted(self, answer, how_many=None):
        """The answer, having said how many records it holds, for the row an audited read leaves. A list is its length,
        and anything else is one unless how_many says otherwise."""
        if how_many is None:
            how_many = len(answer) if isinstance(answer, list) else 1
        self.request.state.read_count = how_many
        return answer

    @property
    def pool(self):
        return self.request.app.state.pool

    @property
    def settings(self):
        return self.request.app.state.settings

    @property
    def base_url(self):
        s = self.settings
        return address.site_address(s)

    def location(self, path):
        return self.base_url + "/api/v2/" + path.lstrip("/")


def _resolve(request):
    app = request.app
    key = apikeys.from_header(request.headers.get("authorization"))
    cookie = None
    with app.state.pool.tx() as tx:
        if key:
            try:
                pepper = app.state.pepper()
            except apikeys.PepperMissing:
                raise errors.OAPError(503, "API keys cannot be checked: the server's key pepper is missing.")
            p = apikeys.resolve(tx, pepper, key, old_names.old_key_re(app))
            if p is None:
                logs.security_event(request, "auth.apikey.refused", "no such key")
                raise errors.OAPError(401, "No corresponding API key found!", apikeys.KEY_REFUSED_WHY)
            return p
        cookie = request.cookies.get(sessions.cookie_name(app.state.settings))
        if cookie:
            p = sessions.resolve(tx, cookie)
            if p is not None:
                if request.method in WRITE_METHODS:
                    _csrf(tx, request, cookie)
                else:
                    _foreign_read(request)
                return p
    if cookie:
        # #103 R42, R96 (2): a request whose session has ended gets one distinct answer, so a screen can protect unsaved
        # work, and is never served. Raised after the transaction, so a session resolve() ended (R93 (4a)) stays ended.
        raise errors.OAPError(401, SESSION_ENDED, "Sign in again to go on. Nothing was done with this request.",
                              headers={"X-OAP-Session": "ended"})
    raise errors.OAPError(401, "No authentication method found.",
                          "Send an API key in the Authorization header.")


SESSION_ENDED = "Session ended."


def top_level(request):
    """Whether the browser says this is the whole tab moving here. A frame, an object, an image or a script is not."""
    return request.headers.get("sec-fetch-mode") == "navigate" and request.headers.get("sec-fetch-dest") == "document"


def _foreign_read(request):
    """A read with a session from another page is refused: a neighbor on the same site gets the cookie with its call, and
    this is what stops it using that. A caller that sends no Sec-Fetch-Site, such as a server, is not a browser's page."""
    if request.headers.get("sec-fetch-site") in ("same-site", "cross-site") and not top_level(request):
        raise errors.forbidden("Requests from another site or address are refused.")


def _own_origins(request):
    """The addresses a browser's write may come from: the Platform's own (OAP_BASE_URL), and on a stack server, for a write
    that arrived at LabLynx.One's site through its published prefix (<site>-teams/oap), that site, where LabLynx.One's
    pages make their writes. The site is the stack file's OAP_SITE_ADDRESS, never the request's."""
    cfg = request.app.state.settings
    own = [cfg.base_url]
    if handoff.on_site(cfg, request):
        own.append(handoff.site_url(cfg, ""))
    return own


def _csrf(tx, request, cookie):
    """A cookie-authenticated write comes from this platform's exact address (on a stack, also the site it arrived at,
    _own_origins) and carries the session's CSRF token. What the browser says about where it came from is judged first, so a token that leaked is no way in from a
    neighbor on the same site. There is no setting that turns the token off: an Origin header never stands in for it."""
    if request.headers.get("sec-fetch-site") in ("same-site", "cross-site"):
        raise errors.forbidden("Requests from another site or address are refused.")
    origin = request.headers.get("origin")
    if origin is not None and origin not in _own_origins(request):
        raise errors.forbidden("Requests from another site or address are refused.")
    token = request.headers.get("x-csrf-token")
    if token:
        want = tx.val("SELECT csrf_hash FROM oap.sessions WHERE id_hash = :h", h=sessions.hash_cookie(cookie))
        if want is not None and hmac.compare_digest(bytes(want), hashlib.sha256(token.encode()).digest()):
            return
        raise errors.forbidden("The CSRF token does not match.")
    raise errors.forbidden("This write needs the session's forged-request token.",
                           "Read it from GET /api/v2/oap/session and send it as X-CSRF-Token.")


SESSION_ENDING_ROUTES = frozenset("/api/v2/oap" + x for x in (
    "/sessions", "/sessions/{handle}", "/users/{user}/sessions", "/users/{user}/sessions/{handle}"))
# #103 R44, R114 (8): the access-grant routes work on a read-only installation; each checks its own permission and changes
# no customer record. Only these exact routes, only by POST.
GRANT_ROUTES = frozenset("/api/v2/oap/access-grants" + x for x in ("", "/{grant_id}/approval", "/{grant_id}/end"))


def _read_only_refusal(request, p):
    """While site setting read_only is on, every write under /api/v2 is refused for a person
    who is not write_exempt (signing out and switching team are not writes of data, and a route
    marked reads_only takes its POST body only to say what to read, and redeeming a ticket opens
    only an application session)."""
    if request.method not in WRITE_METHODS or p.write_exempt:
        return
    if request.method == "POST" and _route_reads_only(request):
        return
    path = request.url.path
    if path.endswith("/api/v2/oap/session") or path.endswith("/api/v2/oap/session/activity"):
        return
    if request.method == "DELETE" and getattr(request.scope.get("route"), "path", None) in SESSION_ENDING_ROUTES:
        return     # #103 R96 (1): ending a session works on a read-only installation, for whoever may end it
    if p.limit and (request.method, getattr(request.scope.get("route"), "path", None)) == limits.TICKET_ROUTE:
        return     # redeeming writes only the ticket's spending, its session and its audit row, so sessions open in an update window
    if getattr(getattr(request.scope.get("route"), "endpoint", None), "oap_read_only_open", False):
        return     # #103 R44: the two sealed records' route (R115 (3)) works on a read-only installation, with its own checks
    if path.endswith("/api/v2/oap/write-policy") and p.is_sysadmin:
        return     # a sysadmin can always turn read-only off again, or the site could lock itself out
    if request.method == "POST" and getattr(request.scope.get("route"), "path", None) in GRANT_ROUTES:
        return     # #103 R44, R114 (8): asking for, approving and ending an access grant work on a read-only installation
    with request.app.state.pool.tx(readonly=True) as tx:
        on = tx.val("SELECT value FROM oap.site_config WHERE name = 'read_only' AND NOT is_secret")
    if str(on or "0") in ("1", "true", "yes"):
        only = getattr(getattr(request.scope.get("route"), "endpoint", None), "oap_read_only_only", None)
        if only is not None and only[0](request):
            request.state.read_only_use = True
            return     # #103 R44: X-28 only as R115 (3)'s key replacement, and the package routes only for the
            #               sealed packages the two sealed records list (D.4150); the route refuses every other use
        raise errors.forbidden(errors.READ_ONLY_MESSAGE)


def _one_number(values):
    """The one number a header says. A value that is not a number answers 400, and so does a header sent twice."""
    if len(values) != 1 or not A_NUMBER.match(values[0]):
        raise errors.bad("X-OAP-Act-For and X-OAP-Act-Team are each one number.")
    return principal_mod.id_or_nobody(values[0])


def _open_session(request, p, person, team):
    """The id of the application session the request presents, or None."""
    sent = request.headers.getlist(ratelimit.APP_SESSION)
    if len(sent) != 1:
        return None
    with request.app.state.pool.tx(readonly=True) as tx:
        return tickets.open_session_id(tx, sent[0], p, person, team)


def _live_session_will_do(request, p):
    """The one exception: a write by an application with no package on the record, on an install that turned the setting on.
    Only the server's settings file can do that."""
    if not request.app.state.settings.act_writes_on_live_session:
        return False
    with request.app.state.pool.tx(readonly=True) as tx:
        return tx.val("SELECT 1 FROM oap.wanted WHERE app = :a", a=p.limit["app"]) is None


def _closed():
    return errors.forbidden(limits.CLOSED_TO_ACTING)


def _acting(request, p):
    """The person a request names, in place of the key that sent it. Each step refuses, and nothing past it is told to
    anyone who fails it: who may name someone, whether the values are numbers, whether the route is open to acting (so
    a closed route says nothing about the person), then whether the request presents an open application session for this
    key, person and team, which answers exactly as a closed route does, so a key alone gets nothing, whoever is named. Then
    whether the application holds the route's permission, and last whether this person may be named, with one answer
    whatever the reason. Only then does the request count as that person's against the rate limits, and its session as used.
    A refused request counts as its credential's own, in the middleware, so naming a different number each time gets nobody
    a new allowance."""
    if not limits.may_name_someone(p.limit):
        raise errors.forbidden("This credential cannot act for anyone.")
    person, team = request.headers.getlist(ratelimit.ACT_FOR), request.headers.getlist(ratelimit.ACT_TEAM)
    if not person or not team:
        raise errors.bad("Send both X-OAP-Act-For and X-OAP-Act-Team.")
    person, team = _one_number(person), _one_number(team)
    if not _route_acts_for(request):
        raise _closed()
    reading = _reading(request)
    session = _open_session(request, p, person, team)
    if session is None and (reading or not _live_session_will_do(request, p)):
        raise _closed()
    have = limits.enforce_acting(request, request.app.state.pool, p.limit, reading)
    with request.app.state.pool.tx(readonly=True) as tx:
        acting = apikeys.acting_as(tx, p, person, team)
        # #64 LVF6t: the team's app list is the switch that lets an application into a team (#152 R3). A session's team reach
        # is fixed when it opens (tickets.open_session), so a team taken off the list later is refused here, on every
        # request, as a closed route: the application reaches nobody in that team from the moment the list changes.
        app = p.limit.get("app") if isinstance(p.limit, dict) else None
        listed = app is None or signup.may_use(tx, team, app)
    if acting is None:              # a session is open only while its person may be named, so with one this is a closed route
        raise _closed() if session else errors.forbidden("That person cannot be acted for.")
    if not listed:
        raise _closed()
    wait = request.app.state.limiter.check(ratelimit.caller_id(request, sessions.cookie_name(request.app.state.settings)) + ":person:%d" % acting.user_id)
    request.state.rate_counted = True
    if wait is not None:
        raise errors.OAPError(429, ratelimit.REFUSED, "retry after %d s" % wait, {"Retry-After": str(wait)})
    if session:
        with request.app.state.pool.tx() as tx:
            tickets.session_used(tx, session)
    return dataclasses.replace(acting, held=have, app_session=session)


def _grant_use(request, p):
    """A key made under an access grant works only on the grant's approved routes (#103 R114 (2), (3)); every use, and
    every refused try, is in the audit log under the grant, saved before the route does anything."""
    from ..auth import grants
    route = getattr(request.scope.get("route"), "path", None)
    ok = route is not None and grants.route_allowed(p.grant, request.method, route) and \
        not ratelimit.names_someone(request)
    with request.app.state.pool.tx() as tx:
        audit.write(tx, audit.actor_for(p, getattr(request.state, "request_id", None)),
                    "access_grant.use" if ok else "access_grant.refused", target="access_grant", new=p.grant["id"],
                    detail={"grant": p.grant["id"], "route": "%s %s" % (request.method, route or request.url.path),
                            "refused": not ok})
    if not ok:
        logs.security_event(request, "auth.grant.refused", "a route outside the key's access grant")
        raise errors.forbidden("This key was made under an access grant that doesn't include this route.")


def ctx(request: Request) -> Ctx:
    p = _resolve(request)
    if p.grant is not None:
        _grant_use(request, p)
    if p.site_scope and request.headers.get("authorization"):       # a site-scope key has its own limit class from now on
        lim = request.app.state.limiter
        who = ratelimit.caller_id(request, sessions.cookie_name(request.app.state.settings))
        if not lim.is_site(who):
            lim.mark_site(who, p.api_key_id)
    request.state.user_id = p.user_id
    request.state.team = p.team_id
    request.state.cred = ("key", p.api_key_id) if p.api_key_id else ("session", p.user_id)      # #103 R108: who a refusal is of
    if ratelimit.APP_SESSION in request.headers and not ratelimit.names_someone(request):
        raise errors.forbidden("An application session stands beside a request that names a person.")
    reading = _reading(request)
    kind_how = access.of(request) if reading else None
    if reading and kind_how is None:
        # #103 R107 (9): a read route with no kind of access in the table (and its catalog entry) is closed, so a route
        # added later can't return records unrecorded.
        raise errors.forbidden(CLOSED_UNRECORDED)
    if ratelimit.names_someone(request):
        p = _acting(request, p)
        request.state.user_id = p.user_id
        request.state.team = p.team_id
        if reading:
            request.state.read_row = ("read.act_for", p, kind_how)
    elif p.limit:
        p = dataclasses.replace(p, **limits.enforce(request, request.app.state.pool, p.limit, p.team_id))
        if p.job and reading:
            request.state.read_row = ("read.job", p, kind_how)
    if kind_how is not None and kind_how[1] == "self":
        request.state.read_row = None                                # the route saves its own entries (access-records)
    elif reading and request.state.read_row is None and kind_how[0] != access.NONE:
        request.state.read_row = ("read.access", p, kind_how)      # #103 R107: every credential's read of records
    _write_lock_refusal(request, p)
    _read_only_refusal(request, p)
    return Ctx(request=request, principal=p, actor=audit.actor_for(p, request.state.request_id))


def query_dict(request):
    """Query parameters as a dict; tags[] (and tags) collected into a list."""
    q = {}
    for k, v in request.query_params.multi_items():
        if k in ("tags[]", "tags"):
            q.setdefault("tags", []).append(v)
        else:
            q[k] = v
    return q
