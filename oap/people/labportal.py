# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""LabPortal (#157 step 3, R15 to R17, R19): a lab's clients and its staff, on the Platform.

THE MODEL (John Jones 2026-12-25). A lab's clients are members of a CLIENT TEAM the lab sets up. They sign in through the
site's normal sign-in (no portal sign-in of their own), arrive by the lab's invitation (never Free sign-up), and land in the
LabPortal app of their client team. Lab staff get ONE view across all of their lab's client teams.

  client      a member of a client team (lab_teams.is_client) of a lab that holds LabPortal. Sees the requests, results and
              messages of the client teams they belong to, and nothing of any other client.
  staff       the lab's owner, a lab administrator, or a person the lab names staff (lab_staff). Sees every request of the
              lab's client teams, filtered by client, status, date and assignee, with a count of what needs action today.
              Never sees another lab's.

THE PURCHASE GATE (R16): ONE ENTITLEMENT LOOKUP, lookup(). It answers whether a lab holds an add-on, from which source and until
when. Every route here, the session answer's labportal part and the app list of a team ask it and nothing else. At launch
LabLynx sales or a site administrator writes the row (grant); the LabLynx.One App Store writes and lapses the same row later,
for LabPortal, space and other apps alike, with no change to a screen or to this gate. A trial holds the add-on but never
includes the public Welcome page (welcome_allowed).

A REQUEST is a record in the client team, made through the Platform's records code with the client's own rights, so the
lab's people read it as any entry of their team; the row in oap.labportal_requests is the lab's index of it (status,
assignee, due date, released results) so staff read one list. Results reach a client only when staff RELEASE them (a
snapshot, as the old LabPortal did), and release needs the request completed.

NOTHING HERE OPENS A SECOND SIGN-IN. The old LabPortal's accounts, sessions, cookies and single sign-on are not carried over.
"""
import datetime as dt
import html
import re

from .. import errors, mail
from ..audit import writer as audit
from ..auth import address, signup
from ..files import uploads as U
from ..db import jsonb
from ..records import kinds as K
from ..records import service as RS
from . import freelimits
from . import labs as L

APP = "labportal"
HOST_APP = "lablynx-one"      # the application that draws LabPortal for a lab's client team (see auth/signup.py may_use)
SOURCES_API = ("sales", "site_admin")           # who may write a grant through the API; the App Store writes 'app_store'
STATUSES = ("submitted", "in_progress", "awaiting_client", "completed", "cancelled")
OPEN = ("submitted", "in_progress", "awaiting_client")
TITLE_MAX = 200
FORM_MAX = 50000
PAGE_MAX = 200
NOT_ON = "LabPortal is not switched on for this lab."
NOT_YOURS = "You do not have access to that."
NOT_STAFF = "Only the lab's staff can do that."
NOT_CLIENT_TEAM = "That is not one of this lab's client teams."


# ------------------------------------------------------------------------------------------------ the entitlement lookup (R16)
def lookup(tx, lab_id, app=APP):
    """THE one entitlement lookup: {held, source, trial, until, granted_at} for this lab and add-on. held is true when a row
    exists and has not ended. Nothing else in the Platform decides whether a lab has LabPortal."""
    row = tx.one("SELECT source, trial, until, granted_at, (until IS NULL OR until > clock_timestamp()) AS live "
                 "FROM oap.lab_entitlements WHERE lab_id = :l AND app = :a", l=lab_id, a=signup.canon(app))
    if row is None:
        return {"held": False, "source": None, "trial": False, "until": None, "granted_at": None}
    return {"held": bool(row["live"]), "source": row["source"], "trial": bool(row["trial"]),
            "until": row["until"].isoformat() if row["until"] else None,
            "granted_at": row["granted_at"].isoformat() if row["granted_at"] else None}


def held(tx, lab_id, app=APP):
    return lookup(tx, lab_id, app)["held"]


def welcome_allowed(tx, lab_id):
    """R16: the public Welcome page needs LabPortal held and not on trial. (The page itself is step 4; it asks this.)"""
    e = lookup(tx, lab_id)
    return e["held"] and not e["trial"]


def team_lab(tx, team_id):
    """{lab_id, is_client} for a team that is in a lab, else None."""
    if team_id is None:
        return None
    r = tx.one("SELECT lab_id, is_client FROM oap.lab_teams WHERE team_id = :t", t=int(team_id))
    return None if r is None else {"lab_id": r["lab_id"], "is_client": bool(r["is_client"])}


def lab_apps_for(tx, team_id, apps):
    """The app list of a team, with LabPortal taken out unless the team's lab holds it (the gate, R16). None (every app) stays
    None: the front end offers LabPortal only from the session answer's labportal part, never from 'every app'."""
    if apps is None or APP not in apps:
        return apps
    tl = team_lab(tx, team_id)
    if tl is None or not held(tx, tl["lab_id"]):
        return [a for a in apps if a != APP]
    return apps


def _lab(tx, lab_id):
    try:
        n = int(lab_id)
    except (TypeError, ValueError):
        n = 0
    row = tx.one("SELECT id, owner_id, name, web_name, branding FROM oap.labs WHERE id = :i", i=n) if 0 < n < 2 ** 31 else None
    if row is None:
        raise errors.not_found("No lab with that id")
    return row


def grant(tx, p, actor, lab_id, body):
    """Switch LabPortal on for a lab (sales or a site administrator, after a sale). body: {source?: sales|site_admin,
    trial?: bool, until?: ISO date}. Writing it again changes the source, the trial flag or the end."""
    if not p.is_sysadmin:
        raise errors.forbidden("Only LabLynx sales or a site administrator can switch LabPortal on.")
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")
    lab = _lab(tx, lab_id)
    b = body if isinstance(body, dict) else {}
    source = str(b.get("source") or "site_admin")
    if source not in SOURCES_API:
        raise errors.bad("Incorrect value for source: sales or site_admin")
    until = None
    if b.get("until") not in (None, ""):
        try:
            until = dt.datetime.fromisoformat(str(b["until"]).replace("Z", "+00:00"))
        except ValueError:
            raise errors.bad("Incorrect value for until: a date such as 2027-12-31")
        if until.tzinfo is None:
            until = until.replace(tzinfo=dt.timezone.utc)
    trial = b.get("trial") in (True, 1, "1", "true")
    tx.run("INSERT INTO oap.lab_entitlements (lab_id, app, source, trial, granted_by, until) "
           "VALUES (:l, :a, :s, :t, :u, :e) ON CONFLICT (lab_id, app) DO UPDATE SET source = EXCLUDED.source, "
           "trial = EXCLUDED.trial, granted_by = EXCLUDED.granted_by, granted_at = clock_timestamp(), until = EXCLUDED.until",
           l=lab["id"], a=APP, s=source, t=trial, u=p.user_id, e=until)
    audit.write(tx, actor, "labportal.grant", target="entitlement", new=APP,
                detail={"lab": lab["id"], "source": source, "trial": trial, "until": until.isoformat() if until else None})
    return {"lab": lab["id"], "app": APP, **lookup(tx, lab["id"])}


def lapse(tx, p, actor, lab_id):
    """Switch LabPortal off for a lab. The row is kept, ended now, so the record of who granted it stays."""
    if not p.is_sysadmin:
        raise errors.forbidden("Only LabLynx sales or a site administrator can switch LabPortal off.")
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")
    lab = _lab(tx, lab_id)
    tx.run("UPDATE oap.lab_entitlements SET until = clock_timestamp() WHERE lab_id = :l AND app = :a", l=lab["id"], a=APP)
    audit.write(tx, actor, "labportal.lapse", target="entitlement", old=APP, detail={"lab": lab["id"]})
    return {"lab": lab["id"], "app": APP, **lookup(tx, lab["id"])}


# ------------------------------------------------------------------------------------------------ who is who
def is_staff(tx, lab_id, user_id):
    """Owner, lab administrator or named staff of this lab."""
    return bool(tx.val("SELECT 1 FROM oap.labs WHERE id = :l AND owner_id = :u "
                       "UNION ALL SELECT 1 FROM oap.lab_admins WHERE lab_id = :l AND user_id = :u "
                       "UNION ALL SELECT 1 FROM oap.lab_staff WHERE lab_id = :l AND user_id = :u LIMIT 1",
                       l=lab_id, u=user_id))


def staff_labs(tx, user_id):
    """Ids of the labs this person works for that hold LabPortal, lowest first."""
    return [r["id"] for r in tx.all(
        "SELECT l.id FROM oap.labs l WHERE (l.owner_id = :u OR EXISTS (SELECT 1 FROM oap.lab_admins a WHERE a.lab_id = l.id AND a.user_id = :u) "
        "OR EXISTS (SELECT 1 FROM oap.lab_staff s WHERE s.lab_id = l.id AND s.user_id = :u)) "
        "AND EXISTS (SELECT 1 FROM oap.lab_entitlements e WHERE e.lab_id = l.id AND e.app = :a "
        "AND (e.until IS NULL OR e.until > clock_timestamp())) ORDER BY l.id", u=user_id, a=APP)]


def client_teams(tx, user_id):
    """[{team, lab}] of the client teams this person belongs to whose lab holds LabPortal."""
    return [{"team": r["team_id"], "lab": r["lab_id"]} for r in tx.all(
        "SELECT lt.team_id, lt.lab_id FROM oap.memberships m JOIN oap.lab_teams lt ON lt.team_id = m.team_id AND lt.is_client "
        "WHERE m.user_id = :u AND NOT m.is_archived AND EXISTS (SELECT 1 FROM oap.lab_entitlements e WHERE e.lab_id = lt.lab_id "
        "AND e.app = :a AND (e.until IS NULL OR e.until > clock_timestamp())) ORDER BY lt.team_id", u=user_id, a=APP)]


def session_part(tx, p):
    """The session answer's labportal part (the front end shows the app from this, never from 'every app'): {role, lab,
    team}. role is client (the current team is a client team the person belongs to), staff, or None."""
    mine = client_teams(tx, p.user_id)
    cur = next((c for c in mine if c["team"] == p.team_id), None)
    if cur is not None:
        lab = L.lab_of(tx, p.team_id)
        return {"role": "client", "lab": _brief(lab), "team": cur["team"], "client_teams": len(mine)}
    labs = staff_labs(tx, p.user_id)
    if labs:
        lab = tx.one("SELECT id, name, web_name, branding FROM oap.labs WHERE id = :i", i=labs[0])
        return {"role": "staff", "lab": _brief(lab), "team": None, "labs": labs}
    if mine:       # a client whose current team is another team: the app is in their client team
        lab = tx.one("SELECT id, name, web_name, branding FROM oap.labs WHERE id = :i", i=mine[0]["lab"])
        return {"role": "client", "lab": _brief(lab), "team": mine[0]["team"], "client_teams": len(mine), "elsewhere": True}
    return {"role": None, "lab": None, "team": None}


def _brief(lab):
    if not lab:
        return None
    b = lab["branding"] if lab.get("branding") else {}
    return {"id": lab["id"], "name": lab["name"], "web_name": lab.get("web_name"), "branding": b}


def _scope(tx, p, lab_param=None):
    """Who is asking, as a dict: {role, lab (staff), teams (client)}. Refuses a person who is neither, or whose lab does
    not hold LabPortal (R16). The one place every route settles this."""
    mine = client_teams(tx, p.user_id)
    cur_client = any(c["team"] == p.team_id for c in mine)
    labs = staff_labs(tx, p.user_id)
    if labs and not (cur_client and lab_param is None):
        lab = labs[0]
        if lab_param not in (None, ""):
            try:
                want = int(lab_param)
            except (TypeError, ValueError):
                want = 0
            if want not in labs:
                raise errors.forbidden(NOT_YOURS)
            lab = want
        return {"role": "staff", "lab": lab, "teams": []}
    if mine:
        return {"role": "client", "lab": None, "teams": [c["team"] for c in mine], "labs": sorted({c["lab"] for c in mine})}
    # nothing: a lab that does not hold LabPortal, or a person with no part in one
    if tx.val("SELECT 1 FROM oap.labs l WHERE l.owner_id = :u OR EXISTS (SELECT 1 FROM oap.lab_admins a WHERE a.lab_id = l.id AND a.user_id = :u) "
              "OR EXISTS (SELECT 1 FROM oap.lab_staff s WHERE s.lab_id = l.id AND s.user_id = :u) "
              "OR EXISTS (SELECT 1 FROM oap.lab_teams t JOIN oap.memberships m ON m.team_id = t.team_id AND m.user_id = :u "
              "WHERE t.lab_id = l.id AND t.is_client) LIMIT 1", u=p.user_id):
        raise errors.forbidden(NOT_ON)
    raise errors.forbidden(NOT_YOURS)


def _writer(p):
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")


# ------------------------------------------------------------------------------------------------ the lab's side: staff, client teams
def _lab_manager(tx, p, lab_id):
    """The account owner, a lab administrator, or a site administrator manages a lab's client teams and staff."""
    lab = _lab(tx, lab_id)
    if not (p.is_sysadmin or lab["owner_id"] == p.user_id
            or tx.val("SELECT 1 FROM oap.lab_admins WHERE lab_id = :l AND user_id = :u", l=lab["id"], u=p.user_id)):
        raise errors.not_found("No lab with that id")        # another owner's lab is not disclosed
    _writer(p)
    if not held(tx, lab["id"]):
        raise errors.forbidden(NOT_ON)
    return lab


def set_staff(tx, p, actor, lab_id, user, on, cfg=None):
    """Name a person as the lab's LabPortal staff, or remove them. user is a person's id or email address. An email address
    no account holds yet is named PENDING (T36, D.5802): see name_pending below."""
    lab = _lab_manager(tx, p, lab_id)
    u = L.user_id_of(tx, user)                  # a person's id, or their email address (the owner's screen names people by email)
    email = str(user or "").strip().lower()
    if u and not L.known_to(tx, p, u, lab["id"]):
        u = 0                                   # 6.2r0 B-01: a person the caller does not know is answered as an address with no
                                                # account: named by email it is a pending grant (they accept by signing in)
    if not u:
        if "@" not in email or not mail.valid_address(email):
            raise errors.not_found("No person with that id or email")
        if on:
            name_pending(tx, p, actor, lab, email, cfg)
        elif not drop_pending(tx, actor, lab["id"], email):
            raise errors.not_found("No person with that id or email")
        return _staff_answer(tx, lab["id"])
    if on:
        tx.run("INSERT INTO oap.lab_staff (lab_id, user_id) SELECT :l, :u WHERE NOT EXISTS "
               "(SELECT 1 FROM oap.lab_staff WHERE lab_id = :l AND user_id = :u)", l=lab["id"], u=u)
        audit.write(tx, actor, "labportal.staff_add", target="user", new=u, detail={"lab": lab["id"]})
    else:
        tx.run("DELETE FROM oap.lab_staff WHERE lab_id = :l AND user_id = :u", l=lab["id"], u=u)
        audit.write(tx, actor, "labportal.staff_remove", target="user", old=u, detail={"lab": lab["id"]})
    return _staff_answer(tx, lab["id"])


def _staff_answer(tx, lab_id):
    return {"lab": lab_id, "staff": [r["user_id"] for r in
                                     tx.all("SELECT user_id FROM oap.lab_staff WHERE lab_id = :l ORDER BY user_id", l=lab_id)],
            "staff_people": staff_people(tx, lab_id), "staff_pending": staff_pending(tx, lab_id)}


# ------------------------------------------------------------------------------------------------ staff named before they have an account
# T36 (D.5802, Teams-launch runbook finding 3). An owner may name as staff an email address that no account holds yet. That
# makes a PENDING STAFF GRANT, and the person is sent the site's own invitation (people/invitations.py) to the lab's own team, so
# they can sign in. The grant becomes real staff (oap.lab_staff) at that person's first sign-in with that address, by the
# invitation link or any other way the site lets them in (api/sso.py calls activate_pending). The audit log has a row for the
# naming (labportal.staff_pending), the activation (labportal.staff_activate) and a removal before sign-in
# (labportal.staff_pending_remove).
#
# WHERE IT IS KEPT. The Platform's structure is frozen and has no table for it, so each pending grant is a row of oap.site_config
# named labportal_staff_pending_<lab>_<hash of the address> whose value is a JSON object, the way invitations and a team's app
# list are kept. The rows are not site settings: GET /api/v2/config leaves them out and PATCH /api/v2/config cannot write them.
# A pending grant does not expire: it stays until it is activated or the owner removes it. The invitation it sent expires as
# every invitation does; naming the address again sends a new one.
PENDING_PREFIX = "labportal_staff_pending_"


def _pending_name(lab_id, email):
    import hashlib
    return "%s%d_%s" % (PENDING_PREFIX, int(lab_id), hashlib.sha256(email.encode("utf-8")).hexdigest()[:24])


def _lab_home_team(tx, lab):
    """The lab's own team the invitation joins: the lowest-numbered team of the lab that is not a client team and that the lab's
    owner owns. None when the lab has none (the grant still activates at the person's first sign-in)."""
    return tx.val("SELECT lt.team_id FROM oap.lab_teams lt JOIN oap.memberships m ON m.team_id = lt.team_id "
                  "AND m.user_id = :o AND m.is_owner AND NOT m.is_archived WHERE lt.lab_id = :l AND NOT lt.is_client "
                  "AND NOT EXISTS (SELECT 1 FROM oap.team_archives a WHERE a.team_id = lt.team_id AND a.restored_at IS NULL) "
                  "ORDER BY lt.team_id LIMIT 1", l=lab["id"], o=lab["owner_id"])


def name_pending(tx, p, actor, lab, email, cfg=None):
    """A pending staff grant for an address with no account (or one the caller does not know), and the invitation that lets the
    person sign in."""
    import json
    from . import invitations
    invitation, team = None, _lab_home_team(tx, lab)
    if team is not None and not (p.is_sysadmin or lab["owner_id"] == p.user_id or L._administers_team(tx, p.user_id, team)):
        team = None                             # 6.2r0 B-02: a lab administrator invites into none of the owner's teams but their
                                                # own; the grant still becomes staff at the person's sign-in
    if team is not None:
        sent = invitations.send(tx, p, actor, cfg, team, {"emails": [email]}, by_lab=True)
        invitation = next((r.get("id") for r in sent["results"] if r.get("result") == "sent"), None)
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    grant_ = {"lab_id": lab["id"], "email": email, "named_by": p.user_id, "named_at": now, "invitation": invitation,
              "team_id": team}
    tx.run("INSERT INTO oap.site_config (name, value, updated_by) VALUES (:n, :v, :u) ON CONFLICT (name) DO UPDATE "
           "SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by",
           n=_pending_name(lab["id"], email), v=json.dumps(grant_, separators=(",", ":"), sort_keys=True), u=p.user_id)
    audit.write(tx, actor, "labportal.staff_pending", team_id=team, target="email", new=email,
                detail={"lab": lab["id"], "email": email, "invitation": invitation, "team": team})
    return grant_


def drop_pending(tx, actor, lab_id, email):
    """Remove a pending staff grant before the person signs in, withdrawing its invitation if still open. True when there was one."""
    import json
    from . import invitations
    row = tx.one("DELETE FROM oap.site_config WHERE name = :n RETURNING value", n=_pending_name(lab_id, email))
    if row is None:
        return False
    g = json.loads(row["value"])
    if g.get("invitation"):
        invitations.withdraw(tx, actor, g["invitation"], "the lab removed this person from its LabPortal staff before they signed in")
    audit.write(tx, actor, "labportal.staff_pending_remove", team_id=g.get("team_id"), target="email", old=email,
                detail={"lab": lab_id, "email": email, "invitation": g.get("invitation")})
    return True


def staff_pending(tx, lab_id):
    """The lab's pending staff grants (addresses named before they had an account), for the owner's screen."""
    import json
    rows = tx.all("SELECT value FROM oap.site_config WHERE name LIKE :p AND NOT is_secret ORDER BY name",
                  p=PENDING_PREFIX.replace("_", "\\_") + "%d\\_%%" % int(lab_id))
    out = [json.loads(r["value"]) for r in rows]
    return sorted(({"email": g["email"], "named_at": g.get("named_at"), "invitation": g.get("invitation")} for g in out),
                  key=lambda g: g["email"])


def activate_pending(tx, user_id, email, request_id=None):
    """At a person's sign-in: every pending staff grant for their address becomes real LabPortal staff, with an audit row each.
    Returns the labs. Called by the sign-in (api/sso.py) in its own transaction, once the person is admitted."""
    import json
    e = str(email or "").strip().lower()
    if not e:
        return []
    rows = tx.all("SELECT name, value FROM oap.site_config WHERE name LIKE :p AND NOT is_secret "
                  "AND lower(CAST(value AS jsonb)->>'email') = :e ORDER BY name FOR UPDATE",
                  p=PENDING_PREFIX.replace("_", "\\_") + "%", e=e)
    labs = []
    for r in rows:
        g = json.loads(r["value"])
        tx.run("DELETE FROM oap.site_config WHERE name = :n", n=r["name"])
        lab_id = g.get("lab_id")
        if not tx.val("SELECT 1 FROM oap.labs WHERE id = :l", l=lab_id):
            continue                       # the lab is gone: nothing to activate
        tx.run("INSERT INTO oap.lab_staff (lab_id, user_id) VALUES (:l, :u) ON CONFLICT DO NOTHING", l=lab_id, u=user_id)
        audit.write(tx, audit.Actor(kind="user", user_id=user_id, request_id=request_id), "labportal.staff_activate",
                    team_id=g.get("team_id"), target="user", new=user_id,
                    detail={"lab": lab_id, "email": e, "userid": user_id, "named_by": g.get("named_by"),
                            "named_at": g.get("named_at"), "invitation": g.get("invitation")})
        labs.append(lab_id)
    return labs


def staff_people(tx, lab_id):
    """The lab's LabPortal staff as people (id, email, name): what the owner's screen lists. Only the lab's own people read it."""
    return [{"id": r["id"], "email": r["email"], "name": " ".join(x for x in (r["firstname"], r["lastname"]) if x)} for r in
            tx.all("SELECT u.id, u.email, u.firstname, u.lastname FROM oap.lab_staff s JOIN oap.users u ON u.id = s.user_id "
                   "WHERE s.lab_id = :l ORDER BY lower(u.email), u.id", l=lab_id)]


def lab_state(tx, lab_id):
    """What the owner's screen shows about LabPortal for a lab: whether it is on (and how), and its staff."""
    e = lookup(tx, lab_id)
    state = "live" if e["held"] and not e["trial"] else "trial" if e["held"] else "lapsed" if e["granted_at"] else "not_purchased"
    return {"state": state, "source": e["source"], "until": e["until"], "staff_people": staff_people(tx, lab_id),
            "staff_pending": staff_pending(tx, lab_id)}


def create_client_team(tx, p, actor, lab_id, body, cfg=None):
    """R15: the lab sets up a client team. It is made in the lab, marked as a client team, owned by the lab's account owner,
    and its app list is LabPortal alone, so a client in it with no other team opens straight into LabPortal."""
    from . import admin
    lab = _lab_manager(tx, p, lab_id)
    b = body if isinstance(body, dict) else {}
    name = admin.check_team_name(tx, b.get("name"))
    team_id = tx.val("INSERT INTO oap.teams (name, visible) VALUES (:n, false) RETURNING id", n=name)
    tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin, is_owner) VALUES (:u, :t, true, true)",
           u=lab["owner_id"], t=team_id)
    tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v)", n=signup.APPS_PREFIX + str(team_id), v=APP)
    tx.run("INSERT INTO oap.lab_teams (team_id, lab_id, is_client) VALUES (:t, :l, true)", t=team_id, l=lab["id"])
    audit.write(tx, actor, "labportal.client_team_create", team_id=team_id, target="team", new=name,
                detail={"lab": lab["id"], "team": team_id})
    out = {"team": team_id, "name": name, "lab": lab["id"]}
    emails = b.get("emails")
    if emails:
        out["invitations"] = invite_client(tx, p, actor, lab["id"], team_id, {"emails": emails}, cfg)
    return out


def _client_team_of(tx, lab_id, team):
    try:
        t = int(team)
    except (TypeError, ValueError):
        t = 0
    if not (0 < t < 2 ** 31) or not tx.val("SELECT 1 FROM oap.lab_teams WHERE team_id = :t AND lab_id = :l AND is_client",
                                           t=t, l=lab_id):
        raise errors.not_found(NOT_CLIENT_TEAM)
    return t


def invite_client(tx, p, actor, lab_id, team, body, cfg=None):
    """R15: the lab invites the client's people to a client team, from one screen. The invitation is the site's own
    (people/invitations.py): a one-time link to the normal sign-in, which makes the account if there is none and joins the
    client team, never a team of its own."""
    from . import invitations
    lab = _lab_manager(tx, p, lab_id)
    t = _client_team_of(tx, lab["id"], team)
    return invitations.send(tx, p, actor, cfg, t, body, by_lab=True)


def client_teams_of_lab(tx, p, lab_id, q):
    """The lab's client teams, a page at a time (a lab may have 300), with how many requests each has open."""
    _scope_staff(tx, p, lab_id)
    limit, offset = _page(q)
    like = "%" + str(q.get("q") or "").strip().lower() + "%"
    total = tx.val("SELECT count(*) FROM oap.lab_teams lt JOIN oap.teams t ON t.id = lt.team_id "
                   "WHERE lt.lab_id = :l AND lt.is_client AND lower(t.name) LIKE :q", l=int(lab_id), q=like)
    rows = tx.all("SELECT t.id, t.name, (SELECT count(*) FROM oap.memberships m WHERE m.team_id = t.id AND NOT m.is_archived) AS people, "
                  "(SELECT count(*) FROM oap.labportal_requests r WHERE r.team_id = t.id AND r.status IN ('submitted','in_progress','awaiting_client')) AS open "
                  "FROM oap.lab_teams lt JOIN oap.teams t ON t.id = lt.team_id WHERE lt.lab_id = :l AND lt.is_client "
                  "AND lower(t.name) LIKE :q ORDER BY lower(t.name), t.id LIMIT :n OFFSET :o", l=int(lab_id), q=like, n=limit, o=offset)
    return {"total": total, "limit": limit, "offset": offset,
            "clients": [{"id": r["id"], "name": r["name"], "people": r["people"], "open": r["open"]} for r in rows]}


def _scope_staff(tx, p, lab_id):
    s = _scope(tx, p, lab_id)
    if s["role"] != "staff":
        raise errors.forbidden(NOT_STAFF)
    return s


def _page(q):
    def num(k, d, hi):
        try:
            v = int(q.get(k)) if q.get(k) not in (None, "") else d
        except (TypeError, ValueError):
            raise errors.bad("Incorrect value for %s: a whole number" % k)
        return max(0, min(v, hi))
    return max(1, num("limit", 50, PAGE_MAX)), num("offset", 0, 10 ** 9)


# ------------------------------------------------------------------------------------------------ requests
# A request needs action when it is open and the ball is with the lab: the client wrote last, or nobody has written and it is new
# (submitted) or in progress and due today or undated. A staff reply hands the ball to the client, so it leaves the count until
# the client writes again (D.5796 item 3).
_LAST = "(SELECT m.from_staff FROM oap.labportal_messages m WHERE m.request_id = r.id ORDER BY m.id DESC LIMIT 1)"
NEEDS = ("(r.status IN ('submitted','in_progress','awaiting_client') AND CASE " + _LAST + " WHEN true THEN false WHEN false THEN true "
         "ELSE (r.status = 'submitted' OR (r.status = 'in_progress' AND (r.due_on IS NULL OR r.due_on <= current_date))) END)")
COLS = ("SELECT r.id, r.lab_id, r.team_id, t.name AS team_name, r.title, r.order_type, r.status, r.assignee_id, "
        "NULLIF(btrim(COALESCE(a.firstname,'') || ' ' || COALESCE(a.lastname,'')), '') AS assignee_name, a.email AS assignee_email, "
        "r.created_by, r.created_at, r.updated_at, r.due_on, r.released_at, " + NEEDS + " AS needs_action, r.rid "
        "FROM oap.labportal_requests r JOIN oap.teams t ON t.id = r.team_id LEFT JOIN oap.users a ON a.id = r.assignee_id")


def _shape(r, staff):
    out = {"id": r["id"], "title": r["title"], "order_type": r["order_type"], "status": r["status"],
           "team": {"id": r["team_id"], "name": r["team_name"]},
           "created_at": r["created_at"].isoformat(), "updated_at": r["updated_at"].isoformat(),
           "due_on": r["due_on"].isoformat() if r["due_on"] else None, "released": r["released_at"] is not None}
    if staff:
        out["assignee"] = None if r["assignee_id"] is None else {"id": r["assignee_id"], "name": r["assignee_name"] or r["assignee_email"]}
        out["needs_action"] = bool(r["needs_action"])
    return out


def list_requests(tx, p, q, seen=None):
    """The requests this person may see. A client: those of their own client teams. Staff: every request of the lab's client
    teams, with filters client, status, date (from, to), assignee (me, none or a person), needs_action, q; a page at a time
    (limit, offset) and a summary that never depends on the page: how many need action today and how many are in each status."""
    s = _scope(tx, p, q.get("lab"))
    staff = s["role"] == "staff"
    where, prm = [], {}
    if staff:
        where.append("r.lab_id = :lab")
        prm["lab"] = s["lab"]
        if q.get("client") not in (None, ""):
            prm["client"] = _int(q["client"], "client")
            where.append("r.team_id = :client")
        if q.get("assignee") not in (None, ""):
            if q["assignee"] == "none":
                where.append("r.assignee_id IS NULL")
            else:
                prm["asg"] = p.user_id if q["assignee"] == "me" else _int(q["assignee"], "assignee")
                where.append("r.assignee_id = :asg")
        if str(q.get("needs_action") or "") in ("1", "true"):
            where.append(NEEDS)
    else:
        where.append("r.team_id = ANY(CAST(:teams AS int[]))")
        prm["teams"] = sorted(s["teams"])
    if q.get("status") not in (None, ""):
        if q["status"] not in STATUSES:
            raise errors.bad("Incorrect value for status: one of %s" % ", ".join(STATUSES))
        prm["status"] = q["status"]
        where.append("r.status = :status")
    for key, op in (("from", ">="), ("to", "<")):
        if q.get(key) not in (None, ""):
            try:
                d = dt.date.fromisoformat(str(q[key]))
            except ValueError:
                raise errors.bad("Incorrect value for %s: a date such as 2027-01-31" % key)
            prm[key] = d if key == "from" else d + dt.timedelta(days=1)       # "to" is the whole of that day
            where.append("r.created_at %s :%s" % (op, key))
    if q.get("q") not in (None, ""):
        prm["like"] = "%" + str(q["q"]).strip().lower() + "%"
        where.append("lower(r.title) LIKE :like")
    limit, offset = _page(q)
    w = " WHERE " + " AND ".join(where)
    total = tx.val("SELECT count(*) FROM oap.labportal_requests r" + w, **prm)
    rows = tx.all(COLS + w + " ORDER BY r.created_at DESC, r.id DESC LIMIT :limit OFFSET :offset", limit=limit, offset=offset, **prm)
    if seen is not None:
        seen.extend(r["rid"] for r in rows if r["rid"] is not None)
    out = {"role": s["role"], "total": total, "limit": limit, "offset": offset, "requests": [_shape(r, staff) for r in rows]}
    if staff:
        out["summary"] = summary(tx, s["lab"], p.user_id)
    return out


def summary(tx, lab_id, user_id=None):
    """Staff's day: how many requests need action today, how many are mine, and how many are in each status."""
    n = tx.one("SELECT count(*) FILTER (WHERE " + NEEDS + ") AS needs, count(*) FILTER (WHERE r.assignee_id = :u AND r.status IN "
               "('submitted','in_progress','awaiting_client')) AS mine, count(*) FILTER (WHERE r.status IN "
               "('submitted','in_progress','awaiting_client')) AS open FROM oap.labportal_requests r WHERE r.lab_id = :l",
               l=lab_id, u=user_id)
    by = {r["status"]: r["n"] for r in tx.all("SELECT status, count(*) AS n FROM oap.labportal_requests WHERE lab_id = :l GROUP BY status",
                                              l=lab_id)}
    return {"needs_action_today": n["needs"], "mine": n["mine"], "open": n["open"], "by_status": {s: by.get(s, 0) for s in STATUSES}}


def _int(v, name):
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for %s: a whole number" % name)
    if not 0 < n < 2 ** 31:
        raise errors.bad("Incorrect value for %s" % name)
    return n


def _request(tx, p, req_id, q=None):
    """A request the person may see, with who is looking: (row, staff?). Anything else is not found, so a client learns
    nothing of another client's requests (R17)."""
    s = _scope(tx, p, (q or {}).get("lab"))
    rid = _int(req_id, "request")
    row = tx.one(COLS + " WHERE r.id = :i", i=rid)
    if row is None:
        raise errors.not_found("No request with that id")
    if s["role"] == "staff":
        if row["lab_id"] != s["lab"]:
            raise errors.not_found("No request with that id")
        return row, True
    if row["team_id"] not in s["teams"]:
        raise errors.not_found("No request with that id")
    return row, False


def read_request(tx, p, req_id, q=None, seen=None):
    """One request with its form, messages, files and (released) results. seen, when given, collects the request's record id
    (rid) so the route can name the record in the access log (#103 R107; D.5796 item 4)."""
    row, staff = _request(tx, p, req_id, q)
    if seen is not None and row["rid"] is not None:
        seen.append(row["rid"])
    out = _shape(row, staff)
    out["files"] = _files(tx, row)
    full = tx.one("SELECT form, results FROM oap.labportal_requests WHERE id = :i", i=row["id"])
    out["form"] = full["form"] or {}
    out["messages"] = [{"id": m["id"], "from_staff": bool(m["from_staff"]), "author": m["author"], "body": m["body"],
                        "created_at": m["created_at"].isoformat()} for m in
                       tx.all("SELECT m.id, m.from_staff, m.body, m.created_at, NULLIF(btrim(COALESCE(u.firstname,'') || ' ' || "
                              "COALESCE(u.lastname,'')), '') AS author FROM oap.labportal_messages m JOIN oap.users u ON u.id = m.author_id "
                              "WHERE m.request_id = :i ORDER BY m.id", i=row["id"])]
    if staff or row["released_at"] is not None:        # a client reads results only once staff have released them
        out["results"] = full["results"]
    out["released_at"] = row["released_at"].isoformat() if row["released_at"] else None
    return out


def _form_html(title, form):
    rows = "".join("<tr><th>%s</th><td>%s</td></tr>" % (html.escape(str(k)), html.escape(str(v))) for k, v in form.items())
    return "<p>%s</p><table>%s</table>" % (html.escape(title), rows)


def create_request(tx, p, actor, body, cfg=None):
    """R15: a client places a request in the client team they are in now. Its content is a record in that team, made through
    the Platform's records code with the client's own rights; the lab's index row follows in the same transaction."""
    _writer(p)
    b = body if isinstance(body, dict) else {}
    s = _scope(tx, p)
    tl = team_lab(tx, p.team_id)
    if tl is None or not tl["is_client"] or p.team_id not in [c["team"] for c in client_teams(tx, p.user_id)]:
        raise errors.forbidden("Switch to your client team to place a request.")
    title = str(b.get("title") or "").strip()
    if not title or len(title) > TITLE_MAX:
        raise errors.bad("Incorrect value for title: 1 to %d characters" % TITLE_MAX)
    form = b.get("form") if b.get("form") is not None else {}
    if not isinstance(form, dict) or len(jsonb(form)) > FORM_MAX or not all(isinstance(k, str) and len(k) <= 120 for k in form):
        raise errors.bad("Incorrect value for form: an object of field names and values")
    form = {k: (v if isinstance(v, (str, int, float, bool)) or v is None else str(v)) for k, v in form.items()}
    otype = str(b.get("order_type") or "general").strip()[:60] or "general"
    due = None
    if b.get("due_on") not in (None, ""):
        try:
            due = dt.date.fromisoformat(str(b["due_on"]))
        except ValueError:
            raise errors.bad("Incorrect value for due_on: a date such as 2027-01-31")
    rec_id = RS.create(tx, p, actor, K.KINDS["experiments"], {"title": title, "body": _form_html(title, form)})
    rid = tx.val("SELECT rid FROM oap.records WHERE kind_id = :k AND id = :i", k=K.KINDS["experiments"].id, i=rec_id)
    req_id = tx.val("INSERT INTO oap.labportal_requests (lab_id, team_id, rid, title, order_type, form, created_by, due_on) "
                    "VALUES (:l, :t, :r, :ti, :o, CAST(:f AS jsonb), :u, :d) RETURNING id",
                    l=tl["lab_id"], t=p.team_id, r=rid, ti=title, o=otype, f=jsonb(form), u=p.user_id, d=due)
    audit.write(tx, actor, "labportal.request_create", team_id=p.team_id, target="request", new=req_id,
                detail={"lab": tl["lab_id"], "record": rec_id})
    team_name = tx.val("SELECT name FROM oap.teams WHERE id = :t", t=p.team_id)
    _notify(tx, cfg, _staff_people(tx, tl["lab_id"]), p.user_id, "New request from %s: %s" % (team_name, title),
            ["%s placed a new request in LabPortal: \"%s\"." % (team_name, title)])
    return read_request(tx, p, req_id)


def update_request(tx, p, actor, req_id, body):
    """Staff set the status, the assignee and the due date. A client may only cancel a request nobody has started."""
    _writer(p)
    b = body if isinstance(body, dict) else {}
    row, staff = _request(tx, p, req_id, b)
    allowed = {"status", "assignee", "due_on", "lab"} if staff else {"status"}
    if set(b) - allowed or not (set(b) - {"lab"}):
        raise errors.bad("Incorrect value: send %s" % ", ".join(sorted(allowed - {"lab"})))
    sets, prm = [], {"i": row["id"]}
    if "status" in b:
        st = b["status"]
        if st not in STATUSES:
            raise errors.bad("Incorrect value for status: one of %s" % ", ".join(STATUSES))
        if not staff and not (st == "cancelled" and row["status"] == "submitted"):
            raise errors.forbidden("You can cancel a request nobody has started.")
        sets.append("status = :st")
        prm["st"] = st
    if "assignee" in b:
        if b["assignee"] in (None, ""):
            sets.append("assignee_id = NULL")
        else:
            a = _int(b["assignee"], "assignee")
            if not is_staff(tx, row["lab_id"], a):
                raise errors.bad("Incorrect value for assignee: a member of the lab's staff")
            sets.append("assignee_id = :a")
            prm["a"] = a
    if "due_on" in b:
        try:
            prm["d"] = dt.date.fromisoformat(str(b["due_on"])) if b["due_on"] not in (None, "") else None
        except ValueError:
            raise errors.bad("Incorrect value for due_on: a date such as 2027-01-31")
        sets.append("due_on = :d")
    tx.run("UPDATE oap.labportal_requests SET %s, updated_at = clock_timestamp() WHERE id = :i" % ", ".join(sets), **prm)
    audit.write(tx, actor, "labportal.request_update", team_id=row["team_id"], target="request", new=row["id"],
                detail={"lab": row["lab_id"], "changed": sorted(k for k in b if k != "lab")})
    return read_request(tx, p, row["id"], b)


def post_message(tx, p, actor, req_id, body, cfg=None):
    _writer(p)
    b = body if isinstance(body, dict) else {}
    row, staff = _request(tx, p, req_id, b)
    text = str(b.get("body") or "").strip()
    if not text or len(text) > 20000:
        raise errors.bad("Incorrect value for body: 1 to 20000 characters")
    tx.run("INSERT INTO oap.labportal_messages (request_id, author_id, from_staff, body) VALUES (:r, :u, :s, :b)",
           r=row["id"], u=p.user_id, s=staff, b=text)
    tx.run("UPDATE oap.labportal_requests SET updated_at = clock_timestamp(), "
           "status = CASE WHEN :s AND status = 'submitted' THEN 'in_progress' ELSE status END WHERE id = :i", i=row["id"], s=staff)
    audit.write(tx, actor, "labportal.message", team_id=row["team_id"], target="request", new=row["id"],
                detail={"lab": row["lab_id"], "from_staff": staff})
    if staff:
        _notify(tx, cfg, _client_people(tx, row["team_id"]), p.user_id, "New message on your request: %s" % row["title"],
                ["%s sent you a message about your request \"%s\"." % (_lab_name(tx, row["lab_id"]), row["title"])])
    else:
        _notify(tx, cfg, _lab_people_for(tx, row), p.user_id, "New message from %s: %s" % (row["team_name"], row["title"]),
                ["%s sent a message about the request \"%s\"." % (row["team_name"], row["title"])])
    return read_request(tx, p, row["id"], b)


def release(tx, p, actor, req_id, body, cfg=None):
    """Staff release results to the client: a snapshot, taken now, of {results: [{name, value, unit?}]}. Needs the request
    completed. Releasing again replaces it (an amended result)."""
    _writer(p)
    b = body if isinstance(body, dict) else {}
    row, staff = _request(tx, p, req_id, b)
    if not staff:
        raise errors.forbidden(NOT_STAFF)
    if row["status"] != "completed":
        raise errors.conflict("Results are released when the request is completed.")
    res = b.get("results")
    if not isinstance(res, list) or not res or len(res) > 500:
        raise errors.bad("Incorrect value for results: a list of {name, value, unit}")
    snap = []
    for x in res:
        if not isinstance(x, dict) or not str(x.get("name") or "").strip():
            raise errors.bad("Incorrect value for results: each needs a name")
        snap.append({"name": str(x["name"]).strip()[:120], "value": str(x.get("value", ""))[:2000],
                     "unit": str(x.get("unit") or "")[:40]})
    tx.run("UPDATE oap.labportal_requests SET results = CAST(:r AS jsonb), released_at = clock_timestamp(), released_by = :u, "
           "updated_at = clock_timestamp() WHERE id = :i", r=jsonb(snap), u=p.user_id, i=row["id"])
    audit.write(tx, actor, "labportal.release", team_id=row["team_id"], target="request", new=row["id"],
                detail={"lab": row["lab_id"], "results": len(snap)})
    _notify(tx, cfg, _client_people(tx, row["team_id"]), p.user_id, "Results are ready: %s" % row["title"],
            ["%s has released the results for your request \"%s\"." % (_lab_name(tx, row["lab_id"]), row["title"])])
    return read_request(tx, p, row["id"], b)


# ------------------------------------------------------------------------------------------------ the access log (D.5796 item 4)
def record_pairs(tx, rids):
    """(kind id, record id) of each request record, for Ctx.disclosed: a read of a request or its form is a read of that
    record, whoever reads it (a lab's staff are not members of the client team, and the log names them all the same)."""
    rids = sorted({int(r) for r in rids if r is not None})
    if not rids:
        return []
    return [(r["kind_id"], r["id"]) for r in
            tx.all("SELECT kind_id, id FROM oap.records WHERE rid = ANY(CAST(:r AS bigint[])) ORDER BY rid", r=rids)]


# ------------------------------------------------------------------------------------------------ files on a request (D.5796 item 1)
FILES_MAX = 50
EXPERIMENTS = K.KINDS["experiments"]


def _files(tx, row):
    """The request's attachments. They are uploads on the request's record in the client team (the Platform's file store, one
    blob per SHA-256), so the client team's storage and its isolation apply as for any record."""
    if row["rid"] is None:
        return []
    return [{"id": u["id"], "name": u["real_name"], "size": u["size"], "type": u["mime"], "comment": u["comment"],
             "from_staff": is_staff(tx, row["lab_id"], u["user_id"]), "uploaded_by": u["who"],
             "uploaded_at": u["uploaded_at"].isoformat() if u["uploaded_at"] else None}
            for u in tx.all("SELECT u.id, u.real_name, u.size, u.mime, u.comment, u.user_id, u.created_at AS uploaded_at, "
                            "NULLIF(btrim(COALESCE(x.firstname,'') || ' ' || COALESCE(x.lastname,'')), '') AS who "
                            "FROM oap.uploads u LEFT JOIN oap.users x ON x.id = u.user_id "
                            "WHERE u.rid = :r AND u.state = 1 ORDER BY u.id", r=row["rid"])]


def _record_of(tx, row):
    rec = tx.one("SELECT id, rid, team_id FROM oap.records WHERE rid = :r", r=row["rid"]) if row["rid"] is not None else None
    if rec is None:
        raise errors.conflict("This request has no record to attach files to.")
    return rec


def may_attach(tx, p, req_id, q=None):
    """Refuses as attach_file() would, before any byte reaches the store: who may see the request, the file count and a full
    team (a Free team's storage limit applies to a client team as to any)."""
    _writer(p)
    row, _staff = _request(tx, p, req_id, q)
    _may_attach_row(tx, row)
    return row


def _may_attach_row(tx, row, adding=0):
    rec = _record_of(tx, row)
    if row["status"] == "cancelled":
        raise errors.conflict("This request is cancelled.")
    if tx.val("SELECT count(*) FROM oap.uploads WHERE rid = :r AND state = 1", r=rec["rid"]) >= FILES_MAX:
        raise errors.bad("A request holds at most %d files." % FILES_MAX)
    freelimits.check_storage(tx, rec["team_id"], adding)


def attach_file(tx, cfg, p, actor, req_id, name, mime, sha, size, comment=None, q=None):
    _writer(p)
    row, staff = _request(tx, p, req_id, q)
    _may_attach_row(tx, row, size)
    rec = _record_of(tx, row)
    uid = U.attach(tx, cfg, actor, EXPERIMENTS, rec, name, mime, sha, size, comment, user_id=p.user_id)
    tx.run("UPDATE oap.labportal_requests SET updated_at = clock_timestamp() WHERE id = :i", i=row["id"])
    audit.write(tx, actor, "labportal.file_add", team_id=row["team_id"], target="request", new=row["id"],
                detail={"lab": row["lab_id"], "upload_id": uid, "from_staff": staff, "size": size})
    return uid


def file_for_download(tx, p, req_id, file_id, q=None, seen=None):
    """A file of a request the person may see; anything else is not found. Names the request's record for the access log."""
    row, _staff = _request(tx, p, req_id, q)
    if seen is not None and row["rid"] is not None:
        seen.append(row["rid"])
    up = None
    if row["rid"] is not None:
        up = tx.one("SELECT * FROM oap.uploads WHERE id = :f AND rid = :r AND state = 1", f=_int(file_id, "file"), r=row["rid"])
    if up is None:
        raise errors.not_found("No file with that id on this request")
    return up


# ------------------------------------------------------------------------------------------------ email notices (D.5796 item 2)
def _staff_people(tx, lab_id):
    """Everyone who works the lab's requests: the owner, the lab administrators and named staff."""
    return tx.all("SELECT u.id, u.email FROM oap.users u WHERE u.id IN ("
                  "SELECT owner_id FROM oap.labs WHERE id = :l UNION SELECT user_id FROM oap.lab_admins WHERE lab_id = :l "
                  "UNION SELECT user_id FROM oap.lab_staff WHERE lab_id = :l) ORDER BY u.id", l=lab_id)


def _client_people(tx, team_id):
    """The members of a client team, except the lab's owner who holds the team for the lab."""
    return tx.all("SELECT u.id, u.email FROM oap.memberships m JOIN oap.users u ON u.id = m.user_id "
                  "WHERE m.team_id = :t AND NOT m.is_archived "
                  "AND NOT EXISTS (SELECT 1 FROM oap.lab_teams lt JOIN oap.labs l ON l.id = lt.lab_id "
                  "WHERE lt.team_id = m.team_id AND l.owner_id = m.user_id) ORDER BY u.id", t=team_id)


def _lab_people_for(tx, row):
    """Who hears of new client work: the assignee when there is one, else all of the lab's staff."""
    if row["assignee_id"] is not None:
        return tx.all("SELECT id, email FROM oap.users WHERE id = :u", u=row["assignee_id"])
    return _staff_people(tx, row["lab_id"])


def _notify(tx, cfg, people, skip_user, subject, lines):
    """One plain email to each person with a valid address, never to the person who did it. The email names the request and the
    site's address and holds no result, no message text and no file name: the reader signs in to read them (lab data stays in
    the product). The Reply-To is the site's mail_reply_to, applied when the outbox sends. Returns how many were queued."""
    n, seen = 0, set()
    link = address.url(cfg, "/") if cfg is not None else ""
    body = "\n\n".join(lines + (["Sign in to read it: %s" % link] if link else []))
    for u in people:
        e = str(u["email"] or "").strip().lower()
        if u["id"] == skip_user or not mail.valid_address(e) or e in seen:
            continue
        seen.add(e)
        mail.queue(tx, e, subject[:200], body)
        n += 1
    return n


def _lab_name(tx, lab_id):
    return tx.val("SELECT name FROM oap.labs WHERE id = :l", l=lab_id) or "Your lab"
