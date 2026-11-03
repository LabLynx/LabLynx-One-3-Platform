# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The platform's old names, honored for 90 days and then refused (Charter Article 4.3, 7.1, 7.2).

This file is the only place the old names are still written, and it is listed as an allowed place in
the workspace's vocabulary check for exactly that reason. Delete it, with its test, after the date in
settings.OLD_NAMES_UNTIL.

  * THE OLD ROUTES. The platform's own routes were under /api/v2/occ until 2026-10-30; they are under
    /api/v2/oap now. Until the end of OLD_NAMES_UNTIL (UTC) a request to an old route answers a
    permanent redirect to the same route under the new prefix, the query string kept: 301 for GET and
    HEAD, 308 for every other method, so a POST, PUT, PATCH or DELETE is repeated with its method and
    body. From the next day an old route answers 404. Compatibility API routes (Charter Article 8)
    never moved and are not touched here.
  * THE OLD KIND VALUES. The platform's own routes took and answered the stored kind codes
    (experiments, experiments_templates, and the lookups named after them). They take and answer the
    platform's own names now (records/kinds.py OWN_NAMES). Until the same date an old value in a
    redirected path, in the query string (kind, kinds), in the structured query's body or in a purge's
    kinds is mapped to the new one, and a team's counts also carry their old keys. From the next day an
    old value is refused like any unknown value.
  * THE OLD SESSION COOKIE. The session cookie was occ_session; it is oap_session now. An old cookie is
    never read: a person who has only the old one is not signed in, and the screen sends them through
    single sign-on once; that one forced sign-in was agreed when the rename was planned. Signing in clears the old
    cookie so it does not linger.
  * THE OLD API KEY PREFIX. Keys were minted occ_<id>_<secret>; they are minted oap_<id>_<secret> now.
    A key made before keeps its own text and its stored hash, and works until the
    end of OLD_NAMES_UNTIL; from the next day it is refused, and its holder makes a new one.
  * THE OLD /info FIELDS. GET /api/v2/info answers occ_version, occ_api_revision and occ_source_url
    beside the oap_ fields until the same date, and not after it.
"""
import datetime as dt
import re
from urllib.parse import parse_qsl, urlencode

from fastapi.responses import JSONResponse, RedirectResponse

OLD_PREFIX = "/api/v2/occ"
NEW_PREFIX = "/api/v2/oap"
OLD_COOKIE = "occ_session"
OLD_KEY_RE = re.compile(r"^occ_(\d{1,10})_([A-Za-z0-9_-]{43})$")
OLD_INFO_KEYS = {"occ_version": "oap_version", "occ_api_revision": "oap_api_revision",
                 "occ_source_url": "oap_source_url"}
OLD_KINDS = {"experiments": "entries", "experiments_templates": "entries_templates"}
OLD_LOOKUPS = {"experiments_status": "entries_status", "experiments_categories": "entries_categories",
               "resources_categories": "items_categories"}
# A team's counts (GET .../teams/{id}/stats): the key each old one is copied from while the window is open.
OLD_STATS_KEYS = {"experiments": "entries", "templates": "entries_templates", "resource_templates": "items_types"}
OLD_SEGMENTS = dict(OLD_KINDS, **OLD_LOOKUPS)


def today_utc():
    return dt.datetime.now(dt.timezone.utc).date()


def is_open(app):
    """True until the end of settings.old_names_until, by the application's clock (app.state.today,
    which a test replaces)."""
    today = getattr(app.state, "today", today_utc)()
    return today <= app.state.settings.old_names_until


def _route_path(scope):
    path, root = scope.get("path") or "", (scope.get("root_path") or "").rstrip("/")
    if root and path.startswith(root + "/"):
        return path[len(root):], root
    return path, root


def is_old_route(scope):
    path, _root = _route_path(scope)
    return path == OLD_PREFIX or path.startswith(OLD_PREFIX + "/")


def answer(request):
    """The answer to a request on an old route: a redirect while the window is open, 404 after it."""
    path, root = _route_path(request.scope)
    if not is_open(request.app):
        return JSONResponse({"code": 404, "message": "Not found",
                             "description": "The platform's own routes are under %s." % NEW_PREFIX},
                            status_code=404)
    rest = [OLD_SEGMENTS.get(seg, seg) for seg in path[len(OLD_PREFIX):].split("/")]
    query = []
    for k, v in parse_qsl(request.url.query, keep_blank_values=True):
        if k in ("kind", "kinds"):
            v = ",".join(OLD_KINDS.get(x.strip(), x.strip()) for x in v.split(","))
        query.append((k, v))
    url = root + NEW_PREFIX + "/".join(rest) + ("?" + urlencode(query) if query else "")
    return RedirectResponse(url, status_code=301 if request.method in ("GET", "HEAD") else 308)


def kind_value(app, value):
    """A kind value from a body or query: an old one mapped to the new name while the window is open."""
    if isinstance(value, str) and value in OLD_KINDS and is_open(app):
        return OLD_KINDS[value]
    return value


def kinds_list(app, values):
    return [kind_value(app, v) for v in values] if isinstance(values, list) else values


def query_body(app, body):
    """The structured query's body with old kind values mapped while the window is open: 'from', and
    the links.<kind>.<field> names wherever a field is named."""
    if not isinstance(body, dict) or not is_open(app):
        return body

    def field(name):
        if isinstance(name, str) and name.startswith("links."):
            parts = name.split(".")
            if len(parts) == 3 and parts[1] in OLD_KINDS:
                return ".".join((parts[0], OLD_KINDS[parts[1]], parts[2]))
        return name

    out = dict(body)
    out["from"] = kind_value(app, out.get("from"))
    for key in ("select", "group_by"):
        if isinstance(out.get(key), list):
            out[key] = [field(x) for x in out[key]]
    for key in ("where", "order_by"):
        if isinstance(out.get(key), list):
            out[key] = [dict(x, field=field(x.get("field"))) if isinstance(x, dict) else x for x in out[key]]
    if isinstance(out.get("aggregates"), list):
        out["aggregates"] = [(a.split(":", 1)[0] + ":" + field(a.split(":", 1)[1])) if isinstance(a, str) and ":" in a
                             else a for a in out["aggregates"]]
    return out


def stats_answer(app, out):
    """A team's counts with the old keys copied in while the window is open."""
    if is_open(app):
        for old, new in OLD_STATS_KEYS.items():
            out[old] = out[new]
        for part in ("by_category", "by_status"):
            for old, new in OLD_KINDS.items():
                if new in out.get(part, {}):
                    out[part][old] = out[part][new]
    return out


def old_key_re(app):
    """The pattern of a key under the former prefix while the window is open, else None."""
    return OLD_KEY_RE if is_open(app) else None


def info_answer(app, out):
    """GET /api/v2/info with the old field names copied in while the window is open."""
    if is_open(app):
        for old, new in OLD_INFO_KEYS.items():
            out[old] = out[new]
    return out


def clear_old_cookie(resp):
    resp.delete_cookie(OLD_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
