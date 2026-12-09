# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""POST /api/v2/oap/access-records: recording an access that LabLynx.One's own server makes (#103 R107 (10), #105 R53).

A report, a record document or a printable copy that an application's server makes, and each view or download of record
data from its saved copy or cache (a saved report, record document, printable copy, cached figure or form), is recorded
here BEFORE the server returns the file. If the call fails, the server returns nothing.

WHO CALLS. Only an application's key acting for a person, with the person's open application session (R66): the person
comes from that verified session and the request's X-OAP-Act-For and X-OAP-Act-Team, never from the body. Anything else
answers as a closed route.

ONE STEP. In one transaction with saving its entry, a call checks again the named person's account, their sign-in (the
platform session the application session lives on), their team and the application session, and that they can open every
record it names AND every record that earlier calls for the same copy named. If any check fails, or the entry can't be
saved, nothing from the call is saved and the answer is one refusal; the application shows nothing. An entry already saved
by an earlier call is never removed.

A COPY. Each file or saved copy has its own number (copy) before its first call. The platform finds a copy's earlier calls
by the application and that number (oap.access_index.copy_ref), so no field marks the last call: every call checks again
everything earlier calls named. A file that needs more entries than one call allows, or covers several teams, makes as
many calls as it needs: every record named in one call is in the call's team (X-OAP-Act-Team), so there is at least one call
for each team. A second view of the same copy makes new calls and so checks access again.

The body: {"copy": "<the copy's number>", "access": "report" | "document" | "print" | "cached",
           "records": [{"kind": "<entries | items | entries_templates | items_types>", "id": <number>}, ...]}
The answer (201): {"recorded": <records this call named>, "rechecked": <records earlier calls named, checked again>,
                   "entries": [<the ids of the audit entries saved>]}.
The route works when read-only mode is on (it changes no customer data) and is meant to work under the installation
write lock too (#103 R115 (3)); it reads no record contents, only whether each one may be opened."""
import dataclasses
import re

from .. import errors
from ..auth import apikeys
from ..packages import tickets
from ..perms import engine
from ..records import kinds as K
from ..records import service as S
from . import access
from . import writer as audit

ROUTE = "POST /api/v2/oap/access-records"
ACCESS = ("report", "document", "print", "cached")
COPY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}\Z")
REFUSED = "Not every record named can be opened by this person now, or their session has ended. Nothing was recorded."


def _parse(body):
    if not isinstance(body, dict):
        raise errors.bad("The request body must be a JSON object")
    copy, kind, records = body.get("copy"), body.get("access"), body.get("records")
    if not isinstance(copy, str) or not COPY_RE.match(copy):
        raise errors.bad("copy: the copy's number, 1 to 100 letters, digits or . _ : -")
    if kind not in ACCESS:
        raise errors.bad("access: one of %s" % ", ".join(ACCESS))
    if not isinstance(records, list) or not records or len(records) > access.MOST_PER_ENTRY:
        raise errors.bad("records: a list of 1 to %d records" % access.MOST_PER_ENTRY)
    pairs = []
    for r in records:
        if not isinstance(r, dict) or r.get("kind") not in K.BY_OWN_NAME:
            raise errors.bad("records: each one is {kind, id}, kind one of %s" % ", ".join(K.BY_OWN_NAME))
        try:
            rid = int(r.get("id"))
        except (TypeError, ValueError):
            raise errors.bad("records: each id is a number")
        if not S.fits_a_table(rid) or rid < 1:
            raise errors.bad("records: each id is a positive number")
        pairs.append((K.BY_OWN_NAME[r["kind"]].id, rid))
    return copy, kind, list(dict.fromkeys(pairs))


def record(tx, p, request_id, body):
    """Check, then save the entry, in the caller's transaction. Raises before anything is saved when a check fails."""
    if not p.acting or p.app_session is None:
        raise errors.forbidden("This route is for an application's server acting for a person in an open application "
                               "session.")
    copy, kind, named = _parse(body)
    from ..packages import limits
    held = p.held or frozenset()
    if any(limits.own_kind_read(K.own_name(K.BY_ID[k])) not in held for k in {k for k, _i in named}):
        raise errors.forbidden(limits.NOT_APPROVED)       # the application holds the read permission of each kind named
    # The person's account, sign-in, team and application session, again, in this transaction.
    still = tx.val("SELECT a.id FROM oap.application_sessions a WHERE a.id = :i AND a.user_id = :u AND :team = ANY(a.teams) "
                   "AND " + tickets._STILL_OPEN, i=p.app_session, u=p.user_id, team=p.team_id,
                   idle=tickets.SESSION_IDLE_MINUTES, most=tickets.SESSION_MOST_HOURS, **tickets.sessions_mod.live_params(tx))
    fresh = apikeys.acting_as(tx, p, p.user_id, p.team_id) if still is not None else None
    if fresh is None:
        raise errors.forbidden(REFUSED)
    fresh = dataclasses.replace(fresh, app_session=p.app_session)
    ref = "%s %s" % (p.limit["app"], copy)
    earlier = [(r["kind_id"], r["record_id"]) for r in tx.all(
        "SELECT DISTINCT kind_id, record_id FROM oap.access_index WHERE copy_ref = :c ORDER BY 1, 2", c=ref)]
    every = list(dict.fromkeys(named + earlier))
    by_kind = {}
    for k, i in every:
        by_kind.setdefault(k, []).append(i)
    for k, ids in by_kind.items():
        rows = S.fetch_many(tx, fresh, K.BY_ID[k], ids, full=False)
        for i in ids:
            row = rows.get(i)
            if row is None or not engine.check(fresh, row, engine.READ):
                raise errors.forbidden(REFUSED)
            if (k, i) in named and row["team_id"] != p.team_id:
                raise errors.bad("Every record named in one call is in the call's team (X-OAP-Act-Team); make one call "
                                 "for each team.")
    ids = access.write(tx, audit.actor_for(fresh, request_id), "read.copy", kind, named, route=ROUTE, team_id=p.team_id,
                       extra={"copy_ref": ref, "rechecked": len(set(earlier) - set(named))}, copy_ref=ref)
    return {"recorded": len(named), "rechecked": len(set(earlier) - set(named)), "entries": ids}
