# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Additions under /api/v2/oap/, a path the Compatibility API does not use, so they can never collide with the
Compatibility API: reorder statuses or categories, read the audit log, verify the audit chain, the
session (read with its CSRF token, switch team, sign out), a person's other sessions (list them, end one or all of
them; a site administrator ends all of one person's), the structured read-only query, paged
change history, history notes, read many records, and the write policy.

A record kind on these routes is the platform's own name (entries, items, entries_templates,
items_types; records/kinds.py OWN_NAMES; Charter 7.1, 7.2), never the stored code; the statuses and
categories are entries_status, items_status, entries_categories and items_categories."""
import json
from typing import Any

from fastapi import APIRouter, Body, Depends, Request, Response
from fastapi.responses import JSONResponse

from ... import errors, timefmt
from ...audit import read as audit_read
from ...audit import report as audit_report
from ...audit import writer as audit
from ...auth import principal as principal_mod
from ...auth import handoff, saml, sessions, signup
from .. import old_names, sso
from ...packages import openable
from ...people import freelimits
from ...people import labs as labs_mod
from ...people import labportal as labportal_mod
from ...people import me as me_svc
from ...people import service as people_svc
from ...people import site as site_svc
from ...perms import engine
from ...records import kinds as K
from ...records import changes as CH
from ...records import lookups as L
from ...records import service as S
from ...records import subs
from .. import convertors  # noqa: F401
from ...records import request_numbers as RN
from ..deps import Ctx, acts_for, ctx, for_jobs, lock_3a, lock_deferred, lock_open, query_dict, reads_only
from .. import lockgate

router = APIRouter(prefix="/api/v2/oap", tags=["additions"])


@router.post("/query", summary="Structured read-only query for reports and dashboards")
@reads_only
@acts_for
@for_jobs
def structured_query(c: Ctx = Depends(ctx), body: Any = Body(None)):
    from ...query import structured
    asked = old_names.query_body(c.request.app, body)
    answer, pairs = structured.run_recorded(c.pool, c.settings, c.principal, asked)
    c.disclosed(pairs)
    # an extra field's value can be one copied from a linked record (R117): a query that shows one names that record too
    shown = (asked.get("select") or []) if isinstance(asked, dict) else []
    c.request.state.shows_linked = any(isinstance(f, str) and f.startswith("meta:") for f in shown if isinstance(shown, list))
    return c.counted(answer, len(answer["rows"]))


@router.post("/access-records", status_code=201, summary="Record an access a server makes: a report, document, printable copy or cached copy")
@reads_only
@acts_for
def access_records(c: Ctx = Depends(ctx), body: Any = Body(None)):
    """#103 R107 (10): the checks and the entry in one transaction (audit/copies.py). The entry is the route's own, so the
    middleware writes no second one."""
    from ...audit import copies
    with c.pool.tx() as tx:
        return copies.record(tx, c.principal, c.request.state.request_id, body)


@router.put("/teams/{team}/{lookup:ownlookup}/order", summary="Reorder statuses or categories in one call")
def reorder(team: str, lookup: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        return L.reorder(tx, c.principal, c.actor, team, K.OWN_LOOKUPS[lookup], body or {})


HISTORY_PAGE = 100                  # a history page when no limit is given
HISTORY_MOST = 1000                 # the most one history page answers; the cursor reads the rest


@router.get("/{kind:ownkind}/{rec_id}/changelog", summary="Paged change history with row ids and previous values")
@acts_for
def changelog(kind: str, rec_id: int, request: Request, c: Ctx = Depends(ctx)):
    q = request.query_params
    try:
        limit = int(q.get("limit") or 0) or HISTORY_PAGE    # 0 asks for no limit, as on a record list
        cursor = int(q["cursor"]) if q.get("cursor") else None
    except ValueError:
        raise errors.bad("limit and cursor are numbers")
    if limit < 0 or limit > HISTORY_MOST:   # a page out of range never quietly reads as a shorter or a cut one
        raise errors.bad("limit must be between 0 and %d" % HISTORY_MOST)
    with c.pool.tx(readonly=True) as tx:
        row = S.fetch(tx, c.principal, K.own(kind), rec_id, full=False)
        engine.readable_or_raise(c.principal, row, errors)
        entries = S.changelog(tx, row["rid"])
        from ...records import private_links        # #103 R117: copied values the reader can't see stay out
        entries = private_links.redact_history(tx, c.principal, tx.val("SELECT metadata FROM oap.records WHERE rid = :r",
                                                                         r=row["rid"]), entries)
        if cursor is not None:
            # the cursor is the id of the entry a page starts at; the history is ordered by time, not by id
            at = next((i for i, e in enumerate(entries) if e["id"] == cursor), None)
            if at is None:   # not one of this record's entries (an older link's id + 1): what lies below it, as before
                at = next((i for i, e in enumerate(entries) if e["id"] < cursor), len(entries))
            entries = entries[at:]
        page = entries[:limit]
        return {"entries": page, "next": str(entries[limit]["id"]) if len(entries) > limit else None}


@router.post("/{kind:ownkind}/batch-read", summary="Read many records by id in one call")
@reads_only
@acts_for
def batch_read(kind: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    body = body or {}
    ids = body.get("ids")
    if not isinstance(ids, list) or len(ids) > 1000:
        raise errors.bad("ids: a list of at most 1000 record ids")
    fields = body.get("fields")
    out = {"records": [], "missing": [], "refused": []}
    with c.pool.tx(readonly=True) as tx:
        k = K.own(kind)
        try:
            ids = [int(rid) for rid in ids]
        except (TypeError, ValueError):
            raise errors.bad("ids must be numbers")
        rows = S.fetch_many(tx, c.principal, k, ids)          # one statement for the lot, in the order asked
        only = set(fields) if isinstance(fields, list) else None
        readable = []
        for rid in ids:
            row = rows.get(rid)
            if row is None or engine.out_of_reach(c.principal, row):
                out["missing"].append(rid)
            elif not engine.check(c.principal, row, engine.READ):
                out["refused"].append(rid)
            else:
                readable.append(row)
        # The parts asked for (comments, steps, uploads, links) read for every record at once, one statement a part
        parts = S.parts_many(tx, c.principal, list({r["rid"]: r for r in readable}.values()), only)
        # #103 R117: the linked records of every record asked for are checked together, one statement per kind, not one
        # record at a time (D.5702: 664 entries of Stability Testing took 4.3 s for their titles, 0.24 s on the old demo)
        links_cache = {}
        if only is None or only & {"metadata", "metadata_decoded"}:
            from ...records import private_links
            metas = []
            for row in readable:
                m = row.get("metadata")
                if isinstance(m, str):
                    try:
                        m = json.loads(m)
                    except ValueError:
                        m = None
                metas.append(m if isinstance(m, dict) else None)
            private_links.prime(tx, c.principal, metas, links_cache)
        for row in readable:
            rec = S.full_shape(tx, c.principal, k, row, c.base_url, with_changelog=False, only=only, parts=parts,
                               links_cache=links_cache)
            out["records"].append({f: rec.get(f) for f in fields} if isinstance(fields, list) else rec)
        c.disclosed((k, row["id"]) for row in readable)
    return c.counted(out, len(out["records"]))


@router.post("/{kind:ownkind}/where-found", summary="Where one word is found in the records the caller may read")
@reads_only
@acts_for
def where_found(kind: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    """Where one word is found (LabLynx.One's Search): {found: {id: [where it was found]}} for one word, among the live
    records of one kind in the teams asked for that the caller may read. The contents of attached files are never
    read: their names and comments are."""
    from ...search import found as F
    body = body if isinstance(body, dict) else {}
    word = body.get("word")
    if not isinstance(word, str) or not word.strip() or len(word) > 500:
        raise errors.bad("word: the text to look for, 1 to 500 characters")
    teams, only = body.get("teams"), body.get("only")
    if not isinstance(teams, list) or not teams or len(teams) > F.MOST_TEAMS:
        raise errors.bad("teams: a list of 1 to %d team ids" % F.MOST_TEAMS)
    if only is not None and (not isinstance(only, list) or len(only) > F.MOST_ONLY):
        raise errors.bad("only: a list of at most %d record ids, or left out" % F.MOST_ONLY)
    try:
        teams = [int(t) for t in teams]
        only = [int(i) for i in only] if only is not None else None
        cap = int(F.MOST if body.get("limit") is None else body["limit"])
    except (TypeError, ValueError):
        raise errors.bad("teams, only and limit are numbers")
    if cap < 1 or cap > F.MOST or any(not (0 < t <= principal_mod.MOST_ID) for t in teams):
        raise errors.bad("limit is 1 to %d; a team id is a positive number" % F.MOST)
    with c.pool.tx(readonly=True) as tx:
        got = F.where_found(tx, c.principal, K.own(kind), word, teams, only, cap)
    c.disclosed((K.own(kind), i) for i in sorted(got))
    return c.counted({"found": {str(i): w for i, w in sorted(got.items())}}, len(got))


@router.get("/{kind:ownkind}/extra-fields", summary="One answer for the extra fields of an area")
@acts_for
def area_extra_fields(kind: str, request: Request, c: Ctx = Depends(ctx)):
    team = request.query_params.get("team")
    try:
        team = int(team) if team not in (None, "") else None
    except ValueError:
        raise errors.bad("Incorrect value for team")
    if team is not None and abs(team) > principal_mod.MOST_ID:
        raise errors.bad("Incorrect value for team")
    body, fields, ids = request.app.state.extra_fields.read_named(c.pool, c.principal, K.own(kind), team)
    c.disclosed((K.own(kind), i) for i in ids)          # #103 R107 (2): every record whose values and counts the answer shows
    return c.counted(Response(body, media_type="application/json"), fields)


@router.get("/{kind:ownkind}/field-names", summary="The names of an area's extra fields in every team, with record counts: site administrators only")
@acts_for
def area_field_names(kind: str, c: Ctx = Depends(ctx)):
    """Field names and how many records use each, per team, never a value (records/field_names.py). The entry that records
    the run is the route's own, saved with the read."""
    from ...records import field_names
    with c.pool.tx() as tx:
        return field_names.read(tx, c.principal, c.actor, K.own(kind), audit)


@router.get("/teams/{team}/member-names", summary="The names of one team's active members")
@acts_for
def team_member_names(team: str, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        team_id, names = people_svc.team_member_names(tx, c.principal, team)
    c.request.state.read_team = team_id          # an acting read's row names the team it answered
    return c.counted(names)


@router.get("/write-policy", summary="Whether the site is read-only and who may write")
def write_policy(c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return site_svc.write_policy(tx, c.principal)


@router.patch("/write-policy", summary="Turn read-only on or off (sysadmin)")
@lock_deferred(lockgate.keep_read_only_request)
def set_write_policy(c: Ctx = Depends(ctx), body: Any = Body(None)):
    with c.pool.tx() as tx:
        site_svc.set_write_policy(tx, c.principal, c.actor, body or {})
        return site_svc.write_policy(tx, c.principal)


# ------------------------------------------------------------------------------------- audit
@router.get("/audit", summary="Read the audit log (newest first, cursor paged)")
def audit_log(request: Request, c: Ctx = Depends(ctx)):
    q = _old_kinds(request)
    with c.pool.tx(readonly=True) as tx:
        answer = audit_read.list_events(tx, c.principal, q)
    if audit_report.is_search(q) and audit_report.sees_others(c.principal):
        # H-03: a search by someone who sees others' events is itself an entry; saved before the answer is sent
        with c.pool.tx() as tx:
            audit_report.record_list_search(tx, c.actor, q, len(answer["events"]))
    return answer


@router.get("/audit/access-report", summary="Who saw a record, or what a person saw, with a CSV export (site administrator)")
def audit_access_report(request: Request, c: Ctx = Depends(ctx)):
    if not c.principal.is_sysadmin:
        raise errors.forbidden("Only a site administrator can read the access report.")
    with c.pool.tx() as tx:
        how, answer = audit_report.access_report(tx, c.principal, c.actor, query_dict(request))
    if how == "csv":
        return Response(answer, media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": 'attachment; filename="access-report.csv"', "Cache-Control": "no-store"})
    return answer


@router.get("/audit/verify", summary="Verify the audit chain with its outside copy (sysadmin): PASS, FAIL, INCOMPLETE or PARTIAL")
def audit_verify(request: Request, c: Ctx = Depends(ctx)):
    # The place's list is read before the database (#103 R89 (1)), so the check and the database read are not one tx.
    return audit_read.verify_whole(c.pool, c.settings, c.principal, query_dict(request))


# ---------------------------------------------------------------- for a site administrator
@router.get("/apikeys", summary="Every live API key on the installation (sysadmin; the hash is always null)")
def all_keys(c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return me_svc.list_all_keys(tx, c.principal)


@router.get("/health", summary="Whether the installation is healthy (sysadmin): 200 whatever the answer")
def health(request: Request, c: Ctx = Depends(ctx)):
    if not c.principal.is_sysadmin:
        raise errors.forbidden("Only a sysadmin can do that.")
    ok, checks = request.app.state.readiness()
    from ...audit import copier
    from ...people import lastadmin
    with c.pool.tx(readonly=True) as tx:
        audit_copy = copier.state(tx)             # shown, never part of ok (#103 R88 (5))
        administrators = lastadmin.state(tx)      # Overview's line on site administrators (#103 R92 (2)); never part of ok
    from ... import writelock
    # The installation write lock (#103 R115 (7)): whether it is on, and the time writes end or ended, that no time is set,
    # or that it can't be read. Nothing else about it. Shown, never part of ok.
    from ...people import standing
    with c.pool.tx(readonly=True) as tx:
        accounts_ending = standing.ending(tx)      # #103 R113 (4): the site administrators' list of warned accounts
    # #110 R26 (D.4810): whether this installation's setup is complete, shown on Overview and Sign-in providers; never part
    # of ok, never a secret, and nothing here changes the record.
    from ...people import handover
    try:
        setup = handover.setup_state(c.pool, c.settings)
    except Exception:  # noqa: BLE001 - the health answer never fails because of this line
        setup = {"state": "unknown", "complete": False, "missing": ["The setup state can't be read."], "builtin": False}
    return {"ok": ok, "checks": checks, "audit_copy": audit_copy,
            "write_lock": writelock.health(c.pool, c.settings), "accounts_ending": accounts_ending,
            "administrators": administrators, "setup": setup}


@router.get("/jobs", summary="The background work: jobs by state, the schedules and the newest jobs (sysadmin)")
def background_jobs(request: Request, c: Ctx = Depends(ctx)):
    from ...worker import jobs as jobs_mod
    if not c.principal.is_sysadmin:
        raise errors.forbidden("Only a sysadmin can do that.")
    q = request.query_params
    state = q.get("state") or None
    if state is not None and state not in jobs_mod.STATES:
        raise errors.bad("Incorrect value for state")
    try:
        limit = int(q.get("limit") or jobs_mod.SITE_PAGE)
    except ValueError:
        raise errors.bad("Incorrect value for limit")
    if not 1 <= limit <= jobs_mod.SITE_MOST:
        raise errors.bad("Incorrect value for limit")
    with c.pool.tx(readonly=True) as tx:
        out = jobs_mod.site_view(tx, state=state, kind=q.get("kind") or None, limit=limit)
    for rows, stamps in ((out["schedules"], ("last_run_at", "next_run_at")),
                         (out["jobs"], ("run_at", "created_at", "finished_at"))):
        for row in rows:
            for k in stamps:
                row[k] = timefmt.out(row[k])
    return out


@router.post("/jobs/{job_id}/retry", summary="Run a failed or dead job again, with a reason (sysadmin, audited)")
def retry_job(job_id: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    from ...worker import jobs as jobs_mod
    if not c.principal.is_sysadmin:
        raise errors.forbidden("Only a sysadmin can do that.")
    if not c.principal.can_write:
        raise errors.forbidden("This API key is read-only.")
    try:
        jid = int(job_id)
    except ValueError:
        jid = 0
    if not 0 < jid < 2 ** 63:
        raise errors.not_found("No job with that id")
    reason = body.get("reason") if isinstance(body, dict) else None
    with c.pool.tx() as tx:
        row = jobs_mod.retry(tx, c.actor, jid, reason)
    for k in ("run_at", "created_at", "finished_at"):
        row[k] = timefmt.out(row[k])
    return row


@router.get("/teams", summary="Every team, with whether it is archived and how many people it has (sysadmin)")
def all_teams(c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return people_svc.site_teams(tx, c.principal)


# ----------------------------------------------------------------------------------- session
def _session_answer(tx, request, p, cookie):
    s = sessions.row(tx, cookie) if cookie and p.via == "session" else None
    ro = site_svc.read_only_on(tx)
    teams = tx.all("SELECT t.id, t.name, m.is_admin FROM oap.memberships m JOIN oap.teams t ON t.id = m.team_id "
                   "WHERE m.user_id = :u AND NOT m.is_archived ORDER BY t.id", u=p.user_id)
    labs_of = labs_mod.labs_of_teams(tx, [t["id"] for t in teams])
    owned = labs_mod.owned_teams(tx, p.user_id)      # the team OWNER flag is read in people/, never in the request code (#103 A146)
    return {"userid": p.user_id, "team": p.team_id, "fullname": p.fullname, "is_sysadmin": 1 if p.is_sysadmin else 0,
            # #157 D.5788: each team says whether the person OWNS it (not the admin flag); lab is the team's lab (R9: the front end
            # shows lab headings only when the person's teams span more than one); the current team's lab carries the branding (R13)
            "teams": labs_mod.session_teams(teams, owned, labs_of),
            "lab": labs_mod.lab_of(tx, p.team_id),
            # #157 step 3: whether the person is a LabPortal client or staff (the app shows from this; the lab must hold LabPortal)
            "labportal": labportal_mod.session_part(tx, p),
            "via": p.via, "expires_at": timefmt.out(s["expires_at"]) if s else None,
            "expires_in": sessions.expires_in(s["expires_at"]) if s else None,
            "csrf_token": sessions.csrf_token_for(request.app.state.pepper(), cookie) if s else None,
            "read_only": 1 if ro else 0, "can_write": 1 if (p.can_write and (not ro or p.write_exempt)) else 0,
            # #152 R3: the apps the current team may use, or null for every app the site offers
            "apps": signup.team_apps(tx, p.team_id),
            # #64 LVF6m: the installed applications the current team may open, each with its brand and its own address; the
            # product's team menu draws the ones the team has switched on (as it draws LabPortal from the labportal part)
            "applications": openable.for_team(tx, request.app.state.settings, p.team_id),
            # #152 R8, R9, R18: the current team's storage limit and use, and its AI (off on a Free team)
            "limits": freelimits.limits(tx, p.team_id)}


@router.get("/session", summary="The current session, with its CSRF token")
def session_read(request: Request, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return _session_answer(tx, request, c.principal, request.cookies.get(sessions.cookie_name(c.settings)))


@router.post("/session/activity", summary="The activity signal: the person really used the page (moves the idle expiry, at most once a minute)")
@lock_open
def session_activity(request: Request, c: Ctx = Depends(ctx)):
    """#103 R42: the only route that moves a session's idle expiry. It needs the person's own signed-in browser session
    (and the CSRF check every session write has); an API key, ticket or application session is refused. Nothing moves
    the total limit."""
    p = c.principal
    if p.via != "session" or p.limit or p.acting or p.app_session:
        raise errors.forbidden("The activity signal needs the person's own signed-in browser session.")
    cookie = request.cookies.get(sessions.cookie_name(c.settings))
    with c.pool.tx() as tx:
        accepted, until = sessions.activity(tx, cookie)
    return {"accepted": 1 if accepted else 0, "expires_at": timefmt.out(until), "expires_in": sessions.expires_in(until)}


@router.get("/notices", summary="Your notices not yet shown: a warning that your account's end date is near (once each)")
def notices(c: Ctx = Depends(ctx)):
    """#103 R113 (4): the person's notice at their next sign-in, made from the stored dates, never from mail or a job."""
    from ...people import standing
    with c.pool.tx(readonly=True) as tx:
        out = standing.notices(tx, c.principal.user_id)
    if c.principal.is_sysadmin and c.principal.via == "session":
        from ... import writelock        # #103 R115 (7): a site administrator's one notice for each lock time
        n = writelock.administrator_notice(c.pool, c.settings, c.principal.user_id)
        if n is not None:
            out.append(n)
    if c.principal.is_sysadmin:
        from ...people import welcome as _w        # #157 A16: held well-known lab web names wait for a site administrator
        with c.pool.tx(readonly=True) as tx:
            n = _w.review_notice(tx)
        if n is not None:
            out.append(n)
    return {"notices": out}


@router.post("/notices/seen", summary="Mark notices as shown, so each is shown once")
@lock_open
def notices_seen(c: Ctx = Depends(ctx), body: Any = Body(None)):
    from ...people import standing
    ids = (body or {}).get("ids") if isinstance(body, dict) else None
    if not isinstance(ids, list) or not all(isinstance(i, int) and not isinstance(i, bool) for i in ids):
        raise errors.bad("Incorrect value for ids: a list of notice numbers")
    with c.pool.tx() as tx:
        return {"marked": standing.notices_seen(tx, c.principal.user_id, ids)}
@router.get("/team-apps", summary="The app list of each team that has one (#152 R3); a team with none may use every app")
@acts_for
def team_apps_read(c: Ctx = Depends(ctx)):
    """A site administrator or a site-scope key reads every list; anyone else only the lists of their own teams. #64 LVF6t:
    open to an application acting for a person (api:site.read), who reads only their own teams' lists (a team-scope key only
    its team's), so a product's front can refuse another application to a team whose list leaves it out."""
    p = c.principal
    with c.pool.tx(readonly=True) as tx:
        got = signup.all_team_apps(tx)
        ai = freelimits.all_team_ai(tx)
        mine = None if (p.is_sysadmin or p.site_scope) else set(p.member_teams)
        plans = freelimits.all_plans(tx, mine)
        # "installed" (#64 LVF6m review): the applications installed through the Platform, by name; for each of these a
        # product's administration shows and sets the team's list, the one switch that lets a team use it (names only)
        installed = openable.installed(tx)
    if not (p.is_sysadmin or p.site_scope):
        got = {t: a for t, a in got.items() if t in p.member_teams}
        ai = {t: a for t, a in ai.items() if t in p.member_teams}
    # "ai": each team whose AI is set by its edition (#152 R9: off on a Free team); a team not named follows the site
    # "plans": each Free team's plan name and storage limit and use (D.5773); an Enterprise team is not named
    c.request.state.read_team = p.team_id        # an acting read's row names the team it was made in
    return c.counted({"teams": {str(t): a for t, a in sorted(got.items())}, "ai": {str(t): a for t, a in sorted(ai.items())},
                      "plans": {str(t): a for t, a in sorted(plans.items())}, "installed": installed}, len(got))


@router.patch("/session", summary="Switch the session's current team")
@lock_open
def session_switch(request: Request, c: Ctx = Depends(ctx), body: Any = Body(None)):
    p = c.principal
    if p.via != "session":
        raise errors.bad("An API key is bound to its team; switching team needs a session.")
    try:
        team = int((body or {}).get("team"))
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for team")
    if team not in p.member_teams:
        raise errors.forbidden("You are not a member of that team.")
    cookie = request.cookies.get(sessions.cookie_name(c.settings))
    with c.pool.tx() as tx:
        if team != p.team_id:
            sessions.switch_team(tx, cookie, team)
            audit.write(tx, c.actor, "auth.switch_team", team_id=team, target="team", old=p.team_id, new=team)
        from ...auth import principal as _pr
        p2 = _pr.load(tx, p.user_id, team, via="session")
        return _session_answer(tx, request, p2, cookie)


@router.delete("/session", summary="Sign out: end the session and clear the cookie")
@lock_open
def session_end(request: Request, c: Ctx = Depends(ctx)):
    p = c.principal
    if p.via != "session":
        raise errors.bad("This request carries an API key, not a session.")
    cookie = request.cookies.get(sessions.cookie_name(c.settings))
    slo = request.query_params.get("slo") in ("1", "true")
    # next: where the provider's LogoutResponse returns the browser, a path on this site only (the
    # rule sign-in uses for next). Checked before anything ends, so a refused value signs nobody out.
    try:
        dest = saml.safe_next(request.query_params.get("next") or "", request.app.state.settings.base_url)
    except saml.SamlError as e:
        raise errors.OAPError(e.status, e.message)
    with c.pool.tx() as tx:
        # slo=1 also asks the identity provider to end its session: the screen sends the browser to
        # logout_url, and the provider returns it to /auth/saml/sls, which sends it on to next.
        url = sso.logout_url(request, tx, cookie, relay_state=dest) if slo else None
        handoff.revoke_both(tx, c.settings, cookie)      # at either address, both sessions one sign-in opened
        audit.write(tx, c.actor, "auth.signout", team_id=p.team_id, target="session")
    resp = JSONResponse({"logout_url": url})
    if url:
        sso.remember_logout(request, resp)      # the provider's answer counts only here, and once (3.0.1 F-015)
    resp.delete_cookie(sessions.cookie_name(c.settings), path=sessions.cookie_path(request.app.state.settings), secure=True, httponly=True, samesite="lax")
    return resp


# ------------------------------------------------------------------------------ a person's sessions
# 3.0.2 review F-020: a person can see the sessions they have open in other browsers and end any of them, and a site
# administrator can end all of one person's, so a session left open on a shared or lost device can be ended. A session
# is named by its handle (sessions.handle), never its cookie or stored hash. Ending one ends it as signing out does at
# that browser: both sessions one sign-in opened on a stack server (handoff.revoke_sign_in), one auth.signout row each.
# Read-only mode refuses these like any other write: its only exceptions are signing out, switching team and a ticket.
def _own_sessions(tx, request, c):
    """The caller's live sessions, each with whether it belongs to the sign-in this request came from."""
    p = c.principal
    if p.via != "session":
        raise errors.bad("This request carries an API key, not a session.")
    cookie = request.cookies.get(sessions.cookie_name(c.settings))
    rows = sessions.live(tx, p.user_id)
    paired = bool(handoff.site(c.settings))
    here = sessions.hash_cookie(cookie) if cookie else None
    mine = next((r for r in rows if bytes(r["id_hash"]) == here), None)
    this_sign_in = sessions.sign_in_key(mine, paired) if mine is not None else None
    return [(r, sessions.sign_in_key(r, paired) == this_sign_in) for r in rows]


def _session_shape(r, current):
    return {"handle": sessions.handle(r["id_hash"]), "current": current, "team": r["team_id"],
            "created_at": timefmt.out(r["created_at"]), "last_seen_at": timefmt.out(r["last_seen_at"]),
            "expires_at": timefmt.out(r["expires_at"]), "user_agent": r["user_agent"]}


def _reason(body):
    """#103 R96 (1): why a site administrator ended sessions, if they said (at most 500 characters)."""
    reason = body.get("reason") if isinstance(body, dict) else None
    if reason is None or reason == "":
        return None
    if not isinstance(reason, str) or len(reason) > 500:
        raise errors.bad("Incorrect value for reason: at most 500 characters")
    return reason


def _ended(tx, c, rows, by, handle=None, reason=None):
    """One auth.signout row for each session ended, as signing out writes; the answer says how many."""
    for r in rows:
        detail = {"by": by, "userid": r["user_id"]}
        if handle:
            detail["session"] = handle
        if reason:
            detail["reason"] = reason
        audit.write(tx, c.actor, "auth.signout", team_id=r["team_id"], target="session", detail=detail)
    return {"ended": len(rows)}


@router.get("/sessions", summary="Your live sessions, the one you are using marked current")
def sessions_list(request: Request, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return [_session_shape(r, cur) for r, cur in _own_sessions(tx, request, c)]


@router.delete("/sessions", summary="End every one of your sessions but the one you are using")
@lock_open
def sessions_end_others(request: Request, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        ended = []
        for r, cur in _own_sessions(tx, request, c):
            if not cur:
                ended += sessions.revoke_hash(tx, r["id_hash"])
        return _ended(tx, c, ended, "self")


@router.delete("/sessions/{handle}", summary="End one of your sessions by its handle")
@lock_open
def sessions_end_one(handle: str, request: Request, c: Ctx = Depends(ctx)):
    with c.pool.tx() as tx:
        found = next(((r, cur) for r, cur in _own_sessions(tx, request, c) if sessions.handle(r["id_hash"]) == handle),
                     None)
        if found is None:       # someone else's, ended or made up: one answer, so a handle says nothing about anyone
            raise errors.not_found()
        if found[1]:
            raise errors.bad("That is the session you are using. Sign out to end it.")
        rows = handoff.revoke_sign_in(tx, c.settings, bytes(found[0]["id_hash"]))
        return _ended(tx, c, rows, "self", handle)


@router.delete("/users/{user}/sessions", summary="End all of one person's sessions (sysadmin)")
@lock_open
def user_sessions_end(user: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    uid = _sysadmin_target(c, user, write=True)
    reason = _reason(body)
    with c.pool.tx() as tx:
        if not tx.val("SELECT 1 FROM oap.users WHERE id = :u AND deleted_at IS NULL", u=uid):
            raise errors.not_found()
        rows = tx.all("UPDATE oap.sessions SET revoked_at = now() WHERE user_id = :u AND revoked_at IS NULL "
                      "AND expires_at > now() RETURNING user_id, team_id", u=uid)
        return _ended(tx, c, rows, "sysadmin", reason=reason)


def _sysadmin_target(c, user, write):
    p = c.principal
    if write and not p.can_write:
        raise errors.forbidden("This API key is read-only.")
    if not p.is_sysadmin:     # as deleting an account: a team admin manages memberships, not a person's sign-ins
        raise errors.forbidden("Only a sysadmin can %s another person's sessions." % ("end" if write else "list"))
    try:
        return int(user)
    except ValueError:
        raise errors.bad("Incorrect value for user")


@router.get("/users/{user}/sessions", summary="One person's live sessions (sysadmin)")
def user_sessions_list(user: str, c: Ctx = Depends(ctx)):
    """#103 R96 (1), X-90: a site administrator lists any person's live sessions; the same shape as X-42, none current."""
    uid = _sysadmin_target(c, user, write=False)
    with c.pool.tx(readonly=True) as tx:
        if not tx.val("SELECT 1 FROM oap.users WHERE id = :u AND deleted_at IS NULL", u=uid):
            raise errors.not_found()
        return [_session_shape(r, False) for r in sessions.live(tx, uid)]


@router.delete("/users/{user}/sessions/{handle}", summary="End one of a person's sessions by its handle (sysadmin)")
@lock_open
def user_session_end_one(user: str, handle: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    """#103 R96 (1), X-91."""
    uid = _sysadmin_target(c, user, write=True)
    reason = _reason(body)
    with c.pool.tx() as tx:
        if not tx.val("SELECT 1 FROM oap.users WHERE id = :u AND deleted_at IS NULL", u=uid):
            raise errors.not_found()
        found = next((r for r in sessions.live(tx, uid) if sessions.handle(r["id_hash"]) == handle), None)
        if found is None:
            raise errors.not_found()
        rows = handoff.revoke_sign_in(tx, c.settings, bytes(found["id_hash"]))
        return _ended(tx, c, rows, "sysadmin", handle, reason)


@router.post("/users/{user}/refuse", summary="Refuse an account (site administrator): it can't sign in until approved again")
@lock_3a(lockgate.refuse)
def user_refuse(user: str, c: Ctx = Depends(ctx), body: Any = Body(None)):
    """#103 R113 (1), (2), (5), R115 (3a) (a). A refused request is a refused try (R108)."""
    from ...people import admin as people_admin
    with c.pool.tx() as tx:
        return people_admin.refuse_account(tx, c.principal, c.actor, user, body)


# ------------------------------------------------------------------------------ unsaved work (#103 R96 (2))
@router.put("/{kind:ownkind}/{rec_id}/draft", summary="Keep your unsaved work on a record on the server")
def draft_save(kind: str, rec_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    from ...records import drafts
    with c.pool.tx() as tx:
        return drafts.save(tx, c.principal, K.own(kind), rec_id, body)


@router.get("/{kind:ownkind}/{rec_id}/draft", summary="Your own unsaved work on a record, and whether the record has changed since")
def draft_read(kind: str, rec_id: int, c: Ctx = Depends(ctx)):
    from ...records import drafts
    with c.pool.tx(readonly=True) as tx:
        return drafts.read(tx, c.principal, K.own(kind), rec_id)


@router.delete("/{kind:ownkind}/{rec_id}/draft", summary="Discard your unsaved work on a record")
def draft_discard(kind: str, rec_id: int, c: Ctx = Depends(ctx)):
    from ...records import drafts
    with c.pool.tx() as tx:
        return drafts.discard(tx, c.principal, K.own(kind), rec_id)


@router.get("/drafts", summary="Your own unsaved work: which records, when saved, whether each record changed since")
def drafts_list(c: Ctx = Depends(ctx)):
    from ...records import drafts
    with c.pool.tx(readonly=True) as tx:
        return drafts.list_own(tx, c.principal)


# ------------------------------------------------------------------------------ correcting a wrong-patient record (#103 R104)
@router.post("/{kind:ownkind}/{rec_id}/corrections", status_code=201, summary="Ask for a record to be corrected (entered on the wrong patient, subject or sample)")
def correction_ask(kind: str, rec_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    from ...records import corrections
    with c.pool.tx() as tx:
        return corrections.ask(tx, c.principal, c.actor, K.own(kind), rec_id, body)


@router.get("/corrections", summary="Corrections you decide and corrections you asked for")
def corrections_list(status: str = None, c: Ctx = Depends(ctx)):
    from ...records import corrections
    with c.pool.tx(readonly=True) as tx:
        return corrections.listing(tx, c.principal, status)


@router.get("/corrections/{cid}", summary="One correction")
def correction_read(cid: int, c: Ctx = Depends(ctx)):
    from ...records import corrections
    with c.pool.tx(readonly=True) as tx:
        return corrections.one(tx, c.principal, cid)


@router.post("/corrections/{cid}/approve", summary="Approve a correction: the record becomes a wrong copy, kept for review")
def correction_approve(cid: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    from ...records import corrections
    with c.pool.tx() as tx:
        return corrections.decide(tx, c.principal, c.actor, cid, True, body)


@router.post("/corrections/{cid}/refuse", summary="Refuse a correction")
def correction_refuse(cid: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    from ...records import corrections
    with c.pool.tx() as tx:
        return corrections.decide(tx, c.principal, c.actor, cid, False, body)


# ------------------------------------------------------------------------------ history notes
@router.post("/{kind:ownkind}/{rec_id}/notes", status_code=201, summary="Add a note to a record's history")
def history_note(kind: str, rec_id: int, c: Ctx = Depends(ctx), body: Any = Body(None)):
    body = body or {}
    target = str(body.get("target") or "").strip()
    text = str(body.get("text") or "").strip()
    if not text:
        raise errors.bad("Incorrect value for text: it is empty")
    if len(text) > 10000 or len(target) > 200:
        raise errors.bad("Incorrect value for text: at most 10000 characters (target 200)")
    k = K.own(kind)
    with c.pool.tx() as tx:
        def make():
            row = subs._record(tx, c.principal, k, rec_id)
            return audit.write(tx, c.actor, "record.note", kind_id=k.id, record_id=row["id"], rid=row["rid"],
                               team_id=row["team_id"], target=target or "note", new=text, at_once=True)

        def still(eid):
            subs._record(tx, c.principal, k, rec_id, right="r", for_update=False)
        eid = RN.create_once(c, tx, "POST /api/v2/oap/{kind}/{id}/notes %s %d" % (kind, rec_id), c.principal.team_id,
                             {"target": target, "text": text}, make, still)
    return Response(status_code=201, headers={
        "Location": c.location("oap/%s/%d/changelog?cursor=%d" % (kind, rec_id, eid))})


@router.get("/changes", summary="Change feed: records changed since a cursor")
def change_feed(request: Request, c: Ctx = Depends(ctx)):
    with c.pool.tx(readonly=True) as tx:
        return CH.feed(tx, c.principal, _old_kinds(request))


def _old_kinds(request):
    """The query parameters, with an old kind value in kind or kinds mapped while the window of api/old_names.py is open."""
    q = query_dict(request)
    for key in ("kind", "kinds"):
        if q.get(key):
            q[key] = ",".join(old_names.kind_value(request.app, x.strip()) for x in str(q[key]).split(","))
    return q
