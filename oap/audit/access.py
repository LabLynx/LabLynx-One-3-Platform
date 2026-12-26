# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Every access to records is recorded (#103 R107).

WHAT IS RECORDED. Each successful view, search, download, export, report and printable copy of records, by every route and
every credential: a person's session, a person's own key, a site-scope key, a key made under an access grant, an
application's key (acting or not) and a job. It is one entry in the audit chain (R38) for each answer, written by
audit/reads.py in the middleware after the route has made its answer and BEFORE the first byte of it leaves the server.
A long list or export uses as many entries as it needs (MOST_PER_ENTRY records each); all of them are saved before
anything is sent.

WHAT AN ENTRY HOLDS. The person (actor_user_id), or the key (api_key_id, its number and never its secret), the time (the
entry's own), the kind of access (detail.access), the team (team_id), the route by its method and path, and each record
disclosed (detail.records, a list of [kind_id, record_id]); one record is also the entry's kind_id and record_id. A key made
under an access grant names the grant (detail.grant), so every use under a grant is recorded as R107 says (R97 (3),
R114 (4)). An application's read for a person also names its application session (R66).

WHAT IS NEVER RECORDED. Search words and record contents: no query text, no field value, no file content and no answer
body. Only the route's shape (its path with the names of its parameters, never their values) and record numbers.

IF IT CAN'T BE RECORDED, NOTHING IS RETURNED. A failure to save the entry raises NotRecorded, which the middleware answers
with one plain 503 and no part of the answer. Read-only mode does not stop recording, because it changes no customer data.

WHICH ROUTES. ROUTES says, for every route that reads (a GET, or a POST marked reads_only), which kind of access it records
and how its disclosed records are found: 'path' (the record the path names), 'set' (the route names them, Ctx.disclosed),
or a picker that reads them from the answer. A read route that is not in ROUTES is closed (R107 (9)), so a route added later
can't miss it: api/deps.py refuses it before it runs. Each entry agrees with the access field of its endpoint catalog entry
(docs/design/endpoints.json; tests/unit/test_access_recording.py). NONE marks a route that returns no record.

THE INDEX. oap.access_index (migration 0029) is built from the entries in the same transaction: one row per record per
entry, so 'who saw this record' (GET /api/v2/oap/audit?accessed=<kind>:<id>) finds every access. The entries are the proof:
check_index compares the index with the entries and rebuild_index makes it again from them (oap access-index)."""
import json

from ..records import kinds as K
from . import writer as audit

NONE = "none"
KINDS = ("view", "list", "search", "download", "export", "print", "report", "document", "cached", NONE)
WITH_LINKED = ("view", "export", "print")   # answers that show a record's copied values from linked records (R117)
MOST_PER_ENTRY = 500           # records named in one entry; a longer answer uses more entries
CATEGORIES = ("read.access", "read.act_for", "read.job", "read.copy")


class NotRecorded(Exception):
    """The access could not be recorded, so nothing of the answer may leave."""


REFUSED_MESSAGE = "This can't be shown: the access could not be recorded."
REFUSED_WHY = "Every view, search, download, export and printable copy of records is recorded first. Nothing was sent."


def _pairs_links(path, answer):
    """A record's links: the record itself and each linked record the answer names."""
    out = list(path)
    for x in answer if isinstance(answer, list) else []:
        if isinstance(x, dict) and x.get("entityid") is not None and x.get("type") in K.KINDS:
            out.append((K.KINDS[x["type"]].id, int(x["entityid"])))
    return out


def _pairs_events(path, answer):
    """Bookings: the item booked, and the entry and item each one links, when the answer shows them."""
    rows = answer if isinstance(answer, list) else [answer]
    out = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        for key, code in (("item", "items"), ("experiment", "experiments"), ("item_link", "items")):
            if r.get(key) is not None:
                out.append((K.KINDS[code].id, int(r[key])))
    return out


def _pairs_requests(path, answer):
    """Open requests: the record each one is on."""
    out = list(path)
    for r in answer if isinstance(answer, list) else []:
        if isinstance(r, dict) and r.get("kind") in K.KINDS and r.get("entity_id") is not None:
            out.append((K.KINDS[r["kind"]].id, int(r["entity_id"])))
    return out


def _pairs_unfinished(path, answer):
    out = []
    for code in ("experiments", "items"):
        for r in (answer or {}).get(code) or []:
            out.append((K.KINDS[code].id, int(r["id"])))
    return out


def _pairs_changes(path, answer):
    out = []
    for r in (answer or {}).get("changes") or []:
        kind = K.BY_OWN_NAME.get(r.get("kind"))
        if kind is not None and r.get("id") is not None:
            out.append((kind.id, int(r["id"])))
    return out


def _pairs_audit(path, answer):
    """The audit log: a row whose values are shown discloses what its record held."""
    out = []
    for r in (answer or {}).get("events") or []:
        kind = K.BY_OWN_NAME.get(r.get("kind"))
        shown = any(r.get(k) is not None for k in ("old_value", "new_value", "detail"))
        if kind is not None and r.get("record_id") is not None and shown:
            out.append((kind.id, int(r["record_id"])))
    return out


PICKERS = {"links": _pairs_links, "events": _pairs_events, "requests": _pairs_requests, "unfinished": _pairs_unfinished,
           "changes": _pairs_changes, "audit": _pairs_audit}

# "METHOD path" (the route's path with its parameter names, as the request's route has it) -> (kind of access, how).
ROUTES = {
    # records and what belongs to them
    "GET /api/v2/{kind}": ("list", "set"),
    "GET /api/v2/{kind}/{rec_id}": ("view", "path"),
    "GET /api/v2/{kind}/{rec_id}/comments": ("view", "path"),
    "GET /api/v2/{kind}/{rec_id}/comments/{comment_id}": ("view", "path"),
    "GET /api/v2/{kind}/{rec_id}/request_actions": ("view", "path"),
    "GET /api/v2/{kind}/{rec_id}/revisions": ("view", "path"),
    "GET /api/v2/{kind}/{rec_id}/revisions/{rev_id}": ("view", "path"),
    "GET /api/v2/{kind}/{rec_id}/steps": ("view", "path"),
    "GET /api/v2/{kind}/{rec_id}/tags": ("view", "path"),
    "GET /api/v2/{kind}/{rec_id}/uploads": ("view", "path"),
    "GET /api/v2/{kind}/{rec_id}/uploads/{upload_id}": ("view", "path"),
    "GET /api/v2/{kind}/{rec_id}/{links}": ("view", "links"),
    "GET /api/v2/oap/{kind}/{rec_id}/changelog": ("view", "path"),
    "GET /api/v2/oap/{kind}/{rec_id}/draft": ("view", "path"),          # a person's own unsaved work on the record (R96 (2))
    "GET /app/download.php": ("download", "set"),
    "GET /api/v2/exports/{export_id}": ("download", "set"),
    "GET /api/v2/events": ("list", "events"),
    "GET /api/v2/event/{event_id}": ("view", "events"),
    "GET /api/v2/oap/request_actions": ("list", "requests"),
    "GET /api/v2/unfinished_steps": ("list", "unfinished"),
    "GET /api/v2/oap/changes": ("list", "changes"),
    "GET /api/v2/oap/audit": ("view", "audit"),
    "POST /api/v2/oap/query": ("search", "set"),
    "POST /api/v2/oap/{kind}/batch-read": ("view", "set"),
    "POST /api/v2/oap/{kind}/where-found": ("search", "set"),
    "GET /api/v2/oap/{kind}/extra-fields": ("report", "set"),      # the values and counts of an area, each record named (R107 (2))
    "GET /api/v2/oap/{kind}/field-names": ("report", "self"),      # field names and counts only, never a value: the route saves its own entry (records/field_names.py)
    "POST /api/v2/oap/access-records": ("report", "self"),        # the route saves its own entries (audit/copies.py)
    # answers that hold no record: names, counts, settings, people, keys, the platform's own business
    **{"GET " + p: (NONE, None) for p in (
        "/api/v2/apikeys", "/api/v2/compounds", "/api/v2/compounds/{compound_id}", "/api/v2/config",
        "/api/v2/exports", "/api/v2/extra_fields_keys", "/api/v2/favtags", "/api/v2/idps", "/api/v2/idps/{idp_id}",
        "/api/v2/idps_sources", "/api/v2/import", "/api/v2/info", "/api/v2/oap/access-grants",
        "/api/v2/oap/access-grants/{grant_id}", "/api/v2/oap/addresses", "/api/v2/oap/drafts", "/api/v2/oap/corrections", "/api/v2/oap/corrections/{cid}", "/api/v2/oap/apikeys",
        "/api/v2/oap/application-tickets/start", "/api/v2/oap/audit/verify", "/api/v2/oap/audit/access-report", "/api/v2/oap/files-check",
        "/api/v2/oap/health", "/api/v2/oap/identifier-scope", "/api/v2/oap/identifiers",
        "/api/v2/oap/identifiers/history", "/api/v2/oap/installation-write-lock", "/api/v2/oap/jobs", "/api/v2/oap/notices",
        "/api/v2/oap/outside-addresses", "/api/v2/oap/packages",
        "/api/v2/oap/packages/{package_id}", "/api/v2/oap/packages/{package_id}/archive", "/api/v2/oap/reported",
        "/api/v2/oap/sealed-records", "/api/v2/oap/storage-facts",
        "/api/v2/oap/session", "/api/v2/oap/sessions", "/api/v2/oap/site/assets/{name}", "/api/v2/oap/store",
        "/api/v2/oap/store/requests", "/api/v2/oap/teams", "/api/v2/oap/teams/{team_id}/stats",
        "/api/v2/oap/teams/{team}/identifier-rule", "/api/v2/oap/teams/{team}/member-names",
        "/api/v2/oap/unit-ceilings", "/api/v2/oap/units", "/api/v2/oap/wanted", "/api/v2/oap/write-policy",
        "/api/v2/oap/api-docs", "/api/v2/oap/api-docs/openapi.json", "/api/v2/oap/api-docs/assets/{name}",
        "/api/v2/reports", "/api/v2/storage_units", "/api/v2/storage_units/{unit_id}",
        "/api/v2/teams", "/api/v2/teams/{team}", "/api/v2/teams/{team}/procurement_requests", "/api/v2/teams/{team}/tags",
        "/api/v2/teams/{team}/teamgroups", "/api/v2/teams/{team}/{lookup}", "/api/v2/teams/{team}/{lookup}/{lookup_id}",
        "/api/v2/todolist", "/api/v2/users", "/api/v2/users/me/notifications", "/api/v2/users/me/sig_keys", "/api/v2/oap/users/{user}/sessions",
        "/api/v2/users/{user}", "/api/v2/openapi.json",
        "/api/v2/oap/team-apps", "/api/v2/teams/{team}/invitations",
        "/api/v2/oap/labs", "/api/v2/oap/labs/{lab}",
        "/api/v2/oap/labs/{lab}/labportal/clients", "/api/v2/oap/labportal/requests", "/api/v2/oap/labportal/requests/{req}",
        "/api/v2/oap/labs/{lab}/welcome", "/api/v2/oap/labs/{lab}/welcome/preview", "/api/v2/oap/labs/{lab}/welcome/files/{file}",
        "/api/v2/oap/welcome-reviews")},   # #157 step 4: a lab's Welcome page holds no record (its files are the lab's own, not a team's)   # #157 step 3: LabPortal's index of requests holds no record       # #152 R3, R4: app lists; a team's invitations; #157 R8: labs
    # #157 step 3 (D.5796 item 4): a request is a record in the client team, so reading the list, one request with its form, or
    # one of its files names that record, for a client and for the lab's staff alike
    "GET /api/v2/oap/labportal/requests": ("list", "set"),
    # 3.0.3 shared app storage (D.5805, R5): each record disclosed, by its number (kind appstore.store.APP_RECORD_KIND)
    "GET /api/v2/apps/{app}/collections/{collection}/records": ("list", "set"),
    "GET /api/v2/apps/{app}/collections/{collection}/records/{rec}": ("view", "set"),
    "GET /api/v2/apps/{app}/collections/{collection}/export": ("export", "set"),
    "POST /api/v2/oap/labportal/requests/search": ("list", "set"),
    "GET /api/v2/oap/labportal/requests/{req}": ("view", "set"),
    "GET /api/v2/oap/labportal/requests/{req}/files/{file_id}": ("download", "set"),
    "POST /api/v2/oap/teams/{team}/identifier-rule/preview": (NONE, None),
}
# Routes outside the API that answer no record and use no credential: the probes and sign-in pages.
OUTSIDE = {"GET /healthz", "GET /readyz", "GET /metrics", "GET /auth/saml/login", "GET /auth/saml/metadata", "GET /auth/saml/emergency",
           "GET /auth/saml/sls", "GET /auth/saml/submit.js",
           # #152: the marketing site's links, the invitation link's page and the new team's name page (no record)
           "GET /signup", "GET /signin", "GET /contact-sales", "GET /invite/{token}", "GET /welcome/team-name",
           # #157 step 4: a lab's public Welcome page, its sign-in screen and its files: no credential, no record
           "GET /lab/{web}", "GET /lab/{web}/sign-in", "GET /lab/{web}/file/{file_id}"}


def route_key(request):
    import re
    route = request.scope.get("route")
    path = getattr(route, "path", None)
    if path is None:
        return None
    return "%s %s" % (request.method, re.sub(r":\w+}", "}", path))


def of(request):
    """(kind of access, how) for this request's route, or None when the route is not in the table (closed)."""
    return ROUTES.get(route_key(request))


def refine(request, kind):
    """The kind of access this answer is: a list with search words is a search, a list or record in another format is an
    export or a printable copy (a PDF), a file's bytes are a download. Only the parameter NAMES are read here."""
    q = request.query_params
    fmt = q.get("format")
    key = route_key(request)
    if key == "GET /api/v2/{kind}/{rec_id}/uploads/{upload_id}":
        return "download" if fmt == "binary" else kind
    if key in ("GET /api/v2/{kind}", "GET /api/v2/{kind}/{rec_id}") and fmt and fmt != "json":
        return "print" if fmt == "pdf" else "export"
    if key == "GET /api/v2/{kind}" and any(q.get(n) for n in ("q", "extended", "fastq", "tags[]", "tags", "related")):
        return "search"
    if key == "GET /api/v2/exports/{export_id}" and fmt != "binary":
        return "view"
    return kind


def disclosed(request, kind_how, body):
    """The records this answer discloses, as (kind_id, record_id) pairs, in order and without repeats; None when the answer
    is not an access to records at all (an export's status). Raises NotRecorded when a route that must name them did not."""
    _kind, how = kind_how
    path = []
    if "rec_id" in request.path_params and "kind" in request.path_params:
        name = request.path_params["kind"]
        kind = K.own(name) if "/oap/" in request.url.path else K.get(name)
        path = [(kind.id, int(request.path_params["rec_id"]))]
    set_ = getattr(request.state, "disclosed", None)
    if set_ is not None:
        pairs = path + list(set_)
    elif how == "path":
        pairs = path
    elif how in PICKERS:
        answer = json.loads(body) if body else None
        pairs = PICKERS[how](path, answer)
    elif how == "set":
        if request.method == "GET" and request.query_params.get("format") != "binary" and \
                route_key(request) == "GET /api/v2/exports/{export_id}":
            return None                    # the status of an export, which holds no record: not an access to one
        raise NotRecorded("the route %s did not name the records it answered" % route_key(request))
    else:
        pairs = []
    seen, out = set(), []
    for p in pairs:
        p = (int(p[0]), int(p[1]))
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


def write(tx, actor, category, access, pairs, *, route, team_id=None, extra=None, copy_ref=None):
    """The entries for one answer, and their index rows, in this transaction. Returns the entries' ids. One record is also
    the entry's own kind_id and record_id (and its rid and team, read here), as an audited read's row always had."""
    chunks = [pairs[i:i + MOST_PER_ENTRY] for i in range(0, len(pairs), MOST_PER_ENTRY)] or [[]]
    row = {}
    if len(pairs) == 1:
        found = tx.one("SELECT rid, team_id FROM oap.records WHERE kind_id = :k AND id = :i", k=pairs[0][0], i=pairs[0][1])
        row = dict(kind_id=pairs[0][0], record_id=pairs[0][1])
        if found is not None:
            row.update(rid=found["rid"], team_id=found["team_id"] if team_id is None else team_id)
    elif team_id is not None:
        row["team_id"] = team_id
    ids, ev, kd, rc = [], [], [], []
    for n, chunk in enumerate(chunks, 1):
        detail = dict({"count": len(pairs)}, **(extra or {}))      # a route's own count, where it gave one
        detail.update(route=route, access=access, records=[[k, i] for k, i in chunk])
        if len(chunks) > 1:
            detail["part"] = [n, len(chunks)]
        eid = audit.write(tx, actor, category, target="read", detail=detail, at_once=True, **row)
        ids.append(eid)
        for k, i in chunk:
            ev.append(eid)
            kd.append(k)
            rc.append(i)
    if ev:
        tx.run("INSERT INTO oap.access_index (event_id, kind_id, record_id, copy_ref) "
               "SELECT e, k, r, :c FROM unnest(CAST(:e AS bigint[]), CAST(:k AS smallint[]), CAST(:r AS int[])) AS t(e, k, r)",
               e=ev, k=kd, r=rc, c=copy_ref)
    return ids


# ------------------------------------------------------------------------------ the index, checked against the entries
_FROM_ENTRIES = ("SELECT a.id AS event_id, CAST(x->>0 AS smallint) AS kind_id, CAST(x->>1 AS int) AS record_id, "
                 "a.detail->>'copy_ref' AS copy_ref FROM oap.audit_events a, "
                 "jsonb_array_elements(a.detail->'records') AS x "
                 "WHERE a.category IN ('read.access', 'read.act_for', 'read.job', 'read.copy') "
                 "AND jsonb_typeof(a.detail->'records') = 'array'")


def check_index(tx):
    """Compare the index with the entries: {ok, missing (in the entries, not the index), extra (in the index, not the
    entries)}, with up to ten of each named."""
    missing = tx.all("SELECT event_id, kind_id, record_id FROM (" + _FROM_ENTRIES + ") e EXCEPT "
                     "SELECT event_id, kind_id, record_id FROM oap.access_index ORDER BY 1 LIMIT 10")
    extra = tx.all("SELECT event_id, kind_id, record_id FROM oap.access_index EXCEPT "
                   "SELECT event_id, kind_id, record_id FROM (" + _FROM_ENTRIES + ") e ORDER BY 1 LIMIT 10")
    return {"ok": not missing and not extra, "missing": [dict(r) for r in missing], "extra": [dict(r) for r in extra]}


def rebuild_index(tx):
    """Make the index again from the entries alone. Returns the number of rows it holds."""
    tx.run("DELETE FROM oap.access_index")
    return tx.run("INSERT INTO oap.access_index (event_id, kind_id, record_id, copy_ref) "
                  "SELECT DISTINCT event_id, kind_id, record_id, copy_ref FROM (" + _FROM_ENTRIES + ") e")
