# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Labs (#157 R8 to R13): a Lab groups an account owner's teams.

A lab is owned and managed by the account owner (the owner of the teams in it) through the API: create, rename, set its
web name, add and remove teams, set the apps its teams may use, set its branding, name its administrators, list. Every
change leaves an audit row. A site administrator may do all of it too, and alone may carry labs over from the Studio's old
site setting (carry_over). A lab administrator manages the teams of their own lab and nothing else.

Names. A lab's name is unique across the installation ignoring case (R11). Its web name, a slug such as acme-labs, is unique
ignoring case too (R12); an existing site path is reserved and refused; a web name a lab once had is kept, so the old
address still reaches the lab (resolve) and no other lab can take it. Names are checked under one lock held to COMMIT, so
two requests at once never both win; the unique indexes (migration 0047) are the second guard. A refusal says only that the
name is not available: it never says whose it is.

Branding (R13) is a logo (a small image held as a data address) and colors. The lab of the team a person is in is read by
lab_of(), which the session answer carries; a team with no lab shows LabLynx's.
"""
import re

from .. import errors
from ..audit import writer as audit
from ..auth import signup
from ..db import jsonb
from . import freelimits

LOCK = "SELECT pg_advisory_xact_lock(hashtext('oap.lab.names'))"
NAME_MAX = 120
WEB_MIN, WEB_MAX = 3, 63
BILLING = "Handled by LabLynx"          # R10: where billing is not yet in the product, the lab shows this
LOGO_MAX = 262144                       # characters of a logo's data address (about 190 KB of image)
LOGO = re.compile(r"data:image/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/]+=*\Z")
COLOR = re.compile(r"#[0-9a-fA-F]{6}\Z")
BRANDING_KEYS = ("logo", "primary", "accent", "text")
WEB_OK = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?\Z")

# R12: the paths this site serves today, which no lab may take. tools/check_lab_reserved_paths.py reads the web server's own
# rules and fails when one of them is missing here, so the list cannot drift. Anything beginning eln is refused as well.
RESERVED = frozenset((
    "one", "admin", "api", "static", "assets", "docs", "login", "logout", "help", "sign-in", "signin", "sign-up", "signup",
    "oap", "occ", "platform", "welcome", "dashboard", "app", "invite", "contact-sales", "healthz", "readyz", "metrics",
    "favicon", "index", "manifest", "uot-portal", "labportal", "labs", "lab", "teams", "team", "auth", "www", "mail",
    "sso", "saml", "oauth", "public", "support", "billing", "root", "system", "test", "demo", "studio",
    "app-api", "fonts", "front-healthz", "lablynxone-maintenance"))     # #157 step 4: the Teams stack front serves these too

TAKEN_NAME = "A lab with that name already exists. Choose a different name."
TAKEN_WEB = "That web name is not available. Choose a different one."
RESERVED_WEB = "That web name is reserved for the site. Choose a different one."
NOT_YOURS = "Only the account owner can change this lab."


# ------------------------------------------------------------------------------------------------ names
def slugify(name):
    """Acme Labs becomes acme-labs: lower case, letters and digits, single hyphens, none at the ends."""
    s = re.sub(r"[^a-z0-9]+", "-", str(name or "").strip().lower()).strip("-")
    return s[:WEB_MAX].strip("-")


def check_web(text):
    """The web name as stored (lower case), or a refusal with a plain message. Reserved paths are refused here."""
    w = str(text or "").strip().lower()
    if not (WEB_MIN <= len(w) <= WEB_MAX) or not WEB_OK.match(w):
        raise errors.bad("Incorrect value for web_name: %d to %d letters, digits and hyphens, none at either end"
                         % (WEB_MIN, WEB_MAX))
    if w in RESERVED or w.startswith("eln"):
        raise errors.conflict(RESERVED_WEB)
    return w


def _name(v):
    n = str(v or "").strip()
    if not n or len(n) > NAME_MAX:
        raise errors.bad("Incorrect value for name: 1 to %d characters" % NAME_MAX)
    return n


def _web_free(tx, web, lab_id=None):
    """Free unless a lab holds it, now or before; the lab itself may take back one of its own."""
    held = tx.val("SELECT lab_id FROM oap.lab_web_names WHERE lower(web_name) = :w", w=web)
    if held is not None and held != lab_id:
        raise errors.conflict(TAKEN_WEB)


def _name_free(tx, name, lab_id=None):
    if tx.val("SELECT 1 FROM oap.labs WHERE lower(name) = lower(:n) AND id IS DISTINCT FROM :i", n=name, i=lab_id):
        raise errors.conflict(TAKEN_NAME)


def resolve(tx, address):
    """R12, R18: the lab an address asks for, by its web name, from a path segment or the first label of a host name
    alike. {id, name, web_name (the current one), forwards (true when the address asked for is a former one)} or None."""
    w = str(address or "").strip().lower().strip("/")
    row = tx.one("SELECT l.id, l.name, l.web_name, n.is_current FROM oap.lab_web_names n JOIN oap.labs l ON l.id = n.lab_id "
                 "WHERE lower(n.web_name) = :w", w=w) if w else None
    if row is None:
        return None
    return {"id": row["id"], "name": row["name"], "web_name": row["web_name"], "forwards": not row["is_current"]}


# ------------------------------------------------------------------------------------------------ rights
def _writer(p):
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")


def owns_a_team(tx, user_id):
    return bool(tx.val("SELECT 1 FROM oap.memberships WHERE user_id = :u AND is_owner AND NOT is_archived LIMIT 1",
                       u=user_id))


def owned_teams(tx, user_id):
    """The ids of the teams this person owns (D.5788: "Teams I own" and YOU OWN follow the owner, not the admin flag)."""
    return {r["team_id"] for r in tx.all("SELECT team_id FROM oap.memberships WHERE user_id = :u AND is_owner AND NOT is_archived",
                                          u=user_id)}


def session_teams(teams, owned, labs_of):
    """The session answer's team list: each team with the admin flag, whether the person owns it (D.5788) and its lab."""
    return [{"id": t["id"], "name": t["name"], "is_admin": 1 if t["is_admin"] else 0,
             "is_owner": 1 if t["id"] in owned else 0, "lab": labs_of.get(t["id"])} for t in teams]


def _owns_team(tx, user_id, team_id):
    return bool(tx.val("SELECT 1 FROM oap.memberships WHERE user_id = :u AND team_id = :t AND is_owner AND NOT is_archived",
                       u=user_id, t=team_id))


def _administers_team(tx, user_id, team_id):
    return bool(tx.val("SELECT 1 FROM oap.memberships WHERE user_id = :u AND team_id = :t AND (is_owner OR is_admin) "
                       "AND NOT is_archived", u=user_id, t=team_id))


def _lab(tx, lab_id):
    try:
        n = int(lab_id)
    except (TypeError, ValueError):
        n = 0
    row = tx.one("SELECT * FROM oap.labs WHERE id = :i", i=n) if 0 < n < 2 ** 31 else None
    if row is None:
        raise errors.not_found("No lab with that id")
    return row


def _is_lab_admin(tx, lab_id, user_id):
    return bool(tx.val("SELECT 1 FROM oap.lab_admins WHERE lab_id = :l AND user_id = :u", l=lab_id, u=user_id))


def _can_see(tx, p, lab):
    return p.is_sysadmin or lab["owner_id"] == p.user_id or _is_lab_admin(tx, lab["id"], p.user_id)


def _manager(tx, p, lab):
    """The account owner (or a site administrator): the only people who rename a lab, set its apps, branding or administrators."""
    _writer(p)
    if not (p.is_sysadmin or lab["owner_id"] == p.user_id):
        raise errors.forbidden(NOT_YOURS)


# ------------------------------------------------------------------------------------------------ values
def _apps(v):
    if v is None:
        return None
    if not isinstance(v, list) or len(v) > 200:
        raise errors.bad("Incorrect value for apps: a list of app ids, or null for every app")
    out = []
    for a in v:
        a = signup.canon(a)
        if not re.fullmatch(r"[a-z0-9][a-z0-9_.:-]{0,79}", a):
            raise errors.bad("Incorrect value for apps: %r is not an app id" % str(a)[:40])
        if a not in out:
            out.append(a)
    return out


def _branding(v):
    if not isinstance(v, dict):
        raise errors.bad("Incorrect value for branding: an object with logo and colors")
    out = {}
    for k, x in v.items():
        if k not in BRANDING_KEYS:
            raise errors.bad("Incorrect value for branding: no such setting %r" % str(k)[:30])
        if x in (None, ""):
            continue
        x = str(x)
        if k == "logo" and not (len(x) <= LOGO_MAX and LOGO.match(x)):
            raise errors.bad("Incorrect value for branding.logo: a PNG, JPEG, GIF or WebP picture under about 190 KB")
        if k != "logo" and not COLOR.match(x):
            raise errors.bad("Incorrect value for branding.%s: a color like #1a5fb4" % k)
        out[k] = x
    return out


# ------------------------------------------------------------------------------------------------ reading
def _teams(tx, lab_id):
    return [{"id": r["id"], "name": r["name"]} for r in
            tx.all("SELECT t.id, t.name FROM oap.lab_teams lt JOIN oap.teams t ON t.id = lt.team_id WHERE lt.lab_id = :l "
                   "ORDER BY lower(t.name), t.id", l=lab_id)]


def _view(tx, lab, full=True):
    teams = _teams(tx, lab["id"])
    ids = [t["id"] for t in teams]
    out = {"id": lab["id"], "name": lab["name"], "web_name": lab["web_name"], "owner": lab["owner_id"],
           "teams": teams, "apps": lab["apps"], "branding": lab["branding"] or {}}
    if full:
        used = freelimits._team_bytes(tx, ids) + freelimits.welcome_bytes(tx, lab_id=lab["id"])   # A10: Welcome files count
        free = freelimits.owner_free_teams(tx, lab["owner_id"])
        limit = freelimits.storage(tx, free[0])[0] if free else None
        out["storage"] = {"used_bytes": used, "limit_bytes": limit}     # R10: storage per lab
        out["billing"] = BILLING
        admins = tx.all("SELECT a.user_id, u.email, u.firstname, u.lastname FROM oap.lab_admins a JOIN oap.users u ON u.id = a.user_id "
                        "WHERE a.lab_id = :l ORDER BY a.user_id", l=lab["id"])
        out["administrators"] = [r["user_id"] for r in admins]
        # the screen names a person by email (it has no use for a number); only the lab's own people read this view
        out["administrator_people"] = [{"id": r["user_id"], "email": r["email"],
                                       "name": " ".join(x for x in (r["firstname"], r["lastname"]) if x)} for r in admins]
        from . import labportal as _lp                     # imported here: labportal.py imports this module
        out["labportal"] = _lp.lab_state(tx, lab["id"])      # D.5798: the owner's screen shows LabPortal's state and staff
        out["former_web_names"] = [r["web_name"] for r in
                                   tx.all("SELECT web_name FROM oap.lab_web_names WHERE lab_id = :l AND NOT is_current "
                                          "ORDER BY since", l=lab["id"])]
    return out


def list_labs(tx, p):
    """The labs this person owns or administers; a site administrator sees every lab."""
    if p.is_sysadmin:
        rows = tx.all("SELECT * FROM oap.labs ORDER BY lower(name), id")
    else:
        rows = tx.all("SELECT * FROM oap.labs l WHERE l.owner_id = :u OR EXISTS (SELECT 1 FROM oap.lab_admins a "
                      "WHERE a.lab_id = l.id AND a.user_id = :u) ORDER BY lower(l.name), l.id", u=p.user_id)
    return [_view(tx, r) for r in rows]


def read(tx, p, lab_id):
    lab = _lab(tx, lab_id)
    if not _can_see(tx, p, lab):
        raise errors.not_found("No lab with that id")        # another owner's lab is not disclosed
    return _view(tx, lab)


def lab_of(tx, team_id):
    """{id, name, web_name, branding} of the lab a team is in, or None (LabLynx's own branding shows)."""
    if team_id is None:
        return None
    r = tx.one("SELECT l.id, l.name, l.web_name, l.branding FROM oap.lab_teams lt JOIN oap.labs l ON l.id = lt.lab_id "
               "WHERE lt.team_id = :t", t=int(team_id))
    return None if r is None else {"id": r["id"], "name": r["name"], "web_name": r["web_name"], "branding": r["branding"] or {}}


def labs_of_teams(tx, team_ids):
    """{team id: {id, name}} for each of these teams that is in a lab."""
    if not team_ids:
        return {}
    return {r["team_id"]: {"id": r["id"], "name": r["name"]} for r in
            tx.all("SELECT lt.team_id, l.id, l.name FROM oap.lab_teams lt JOIN oap.labs l ON l.id = lt.lab_id "
                   "WHERE lt.team_id = ANY(CAST(:t AS int[]))", t=sorted(team_ids))}


def lab_apps(tx, team_id):
    """The apps the team's lab allows, or None when the team has no lab or its lab allows every app (R10)."""
    if team_id is None:
        return None
    raw = tx.val("SELECT l.apps FROM oap.lab_teams lt JOIN oap.labs l ON l.id = lt.lab_id WHERE lt.team_id = :t",
                 t=int(team_id))
    return None if raw is None else list(raw)


# ------------------------------------------------------------------------------------------------ writing
def create(tx, p, actor, body):
    _writer(p)
    b = body if isinstance(body, dict) else {}
    owner = p.user_id
    if b.get("owner") is not None:
        if not p.is_sysadmin:
            raise errors.forbidden(NOT_YOURS)
        owner = int(b["owner"]) if str(b["owner"]).isdigit() else 0
        if not tx.val("SELECT 1 FROM oap.users WHERE id = :u", u=owner):
            raise errors.bad("Incorrect value for owner")
    elif not (p.is_sysadmin or owns_a_team(tx, p.user_id)):
        raise errors.forbidden("Only an account owner, the owner of a team, can make a lab.")
    name = _name(b.get("name"))
    web = check_web(b.get("web_name") if b.get("web_name") is not None else slugify(name))
    apps = _apps(b.get("apps")) if "apps" in b else None
    branding = _branding(b["branding"]) if "branding" in b else {}
    tx.val(LOCK)
    _name_free(tx, name)
    _web_free(tx, web)
    lab_id = tx.val("INSERT INTO oap.labs (owner_id, name, web_name, apps, branding, origin) "
                    "VALUES (:o, :n, :w, CAST(:a AS jsonb), CAST(:b AS jsonb), :g) RETURNING id",
                    o=owner, n=name, w=web, a=jsonb(apps), b=jsonb(branding),
                    g=str(b["origin"])[:80] if p.is_sysadmin and b.get("origin") else None)
    tx.run("INSERT INTO oap.lab_web_names (web_name, lab_id) VALUES (:w, :l)", w=web, l=lab_id)
    audit.write(tx, actor, "lab.create", target="lab", new=name, detail={"lab": lab_id, "web_name": web, "owner": owner})
    for t in b.get("teams") or []:
        add_team(tx, p, actor, lab_id, t)
    return _view(tx, _lab(tx, lab_id))


def update(tx, p, actor, lab_id, body):
    lab = _lab(tx, lab_id)
    if not _can_see(tx, p, lab):
        raise errors.not_found("No lab with that id")
    _manager(tx, p, lab)
    b = body if isinstance(body, dict) else {}
    unknown = set(b) - {"name", "web_name", "apps", "branding"}
    if unknown or not b:
        raise errors.bad("Incorrect value: send name, web_name, apps or branding")
    new_name = _name(b["name"]) if "name" in b else None
    new_web = check_web(b["web_name"]) if "web_name" in b else None
    apps = _apps(b["apps"]) if "apps" in b else None
    branding = _branding(b["branding"]) if "branding" in b else None
    tx.val(LOCK)
    lid = lab["id"]
    if new_name is not None and new_name != lab["name"]:
        _name_free(tx, new_name, lid)
        tx.run("UPDATE oap.labs SET name = :n WHERE id = :i", n=new_name, i=lid)
        audit.write(tx, actor, "lab.rename", target="name", old=lab["name"], new=new_name, detail={"lab": lid})
    if new_web is not None and new_web != lab["web_name"]:
        _web_free(tx, new_web, lid)
        # the old web name is kept, pointing at this lab: it forwards, and nobody else can take it
        tx.run("UPDATE oap.lab_web_names SET is_current = false WHERE lab_id = :l AND is_current", l=lid)
        if tx.val("SELECT 1 FROM oap.lab_web_names WHERE lower(web_name) = :w", w=new_web):
            tx.run("UPDATE oap.lab_web_names SET is_current = true WHERE lower(web_name) = :w", w=new_web)
        else:
            tx.run("INSERT INTO oap.lab_web_names (web_name, lab_id) VALUES (:w, :l)", w=new_web, l=lid)
        tx.run("UPDATE oap.labs SET web_name = :w WHERE id = :i", w=new_web, i=lid)
        audit.write(tx, actor, "lab.web_name", target="web_name", old=lab["web_name"], new=new_web, detail={"lab": lid})
    if "apps" in b:
        tx.run("UPDATE oap.labs SET apps = CAST(:a AS jsonb) WHERE id = :i", a=jsonb(apps), i=lid)
        audit.write(tx, actor, "lab.apps", target="apps", old=",".join(lab["apps"]) if lab["apps"] is not None else "all",
                    new=",".join(apps) if apps is not None else "all", detail={"lab": lid})
    if branding is not None:
        tx.run("UPDATE oap.labs SET branding = CAST(:b AS jsonb) WHERE id = :i", b=jsonb(branding), i=lid)
        audit.write(tx, actor, "lab.branding", target="branding", detail={"lab": lid, "keys": sorted(branding)})
    return _view(tx, _lab(tx, lid))


def add_team(tx, p, actor, lab_id, team):
    lab = _lab(tx, lab_id)
    _writer(p)
    admin_here = _is_lab_admin(tx, lab["id"], p.user_id)
    if not _can_see(tx, p, lab):
        raise errors.not_found("No lab with that id")
    try:
        t = int(team)
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for team")
    name = tx.val("SELECT name FROM oap.teams WHERE id = :t", t=t) if 0 < t < 2 ** 31 else None
    if name is None:
        raise errors.not_found("No team with that id")
    if not p.is_sysadmin:
        if not _owns_team(tx, lab["owner_id"], t):
            raise errors.forbidden("A lab holds only teams its account owner owns.")
        if admin_here and lab["owner_id"] != p.user_id and not _administers_team(tx, p.user_id, t):
            raise errors.forbidden("A lab administrator manages only their own teams.")
    other = tx.val("SELECT lab_id FROM oap.lab_teams WHERE team_id = :t", t=t)
    if other == lab["id"]:
        return _view(tx, lab)
    if other is not None:
        raise errors.conflict("That team is already in a lab. Remove it from there first.")
    tx.run("INSERT INTO oap.lab_teams (team_id, lab_id) VALUES (:t, :l)", t=t, l=lab["id"])
    audit.write(tx, actor, "lab.team_add", team_id=t, target="team", new=t, detail={"lab": lab["id"]})
    return _view(tx, lab)


def remove_team(tx, p, actor, lab_id, team):
    lab = _lab(tx, lab_id)
    _writer(p)
    admin_here = _is_lab_admin(tx, lab["id"], p.user_id)
    if not _can_see(tx, p, lab):
        raise errors.not_found("No lab with that id")
    try:
        t = int(team)
    except (TypeError, ValueError):
        raise errors.bad("Incorrect value for team")
    if not 0 < t < 2 ** 31 or not tx.val("SELECT 1 FROM oap.lab_teams WHERE team_id = :t AND lab_id = :l", t=t, l=lab["id"]):
        raise errors.not_found("That team is not in this lab")
    if (not p.is_sysadmin and lab["owner_id"] != p.user_id and admin_here
            and not _administers_team(tx, p.user_id, t)):
        raise errors.forbidden("A lab administrator manages only their own teams.")
    tx.run("DELETE FROM oap.lab_teams WHERE team_id = :t", t=t)
    audit.write(tx, actor, "lab.team_remove", team_id=t, target="team", old=t, detail={"lab": lab["id"]})
    return _view(tx, lab)


def user_id_of(tx, token):
    """A person named by id or by email address (the owner's screen names people by email). 0 when nobody has it. Callers that
    answer with the person's email or name check known_to first (6.2r0 B-01)."""
    t = str(token or "").strip()
    if t.isdigit() and int(t) < 2 ** 31:
        return int(t) if tx.val("SELECT 1 FROM oap.users WHERE id = :u", u=int(t)) else 0
    if "@" in t and len(t) <= 254:
        return tx.val("SELECT id FROM oap.users WHERE lower(email) = lower(:e) ORDER BY id LIMIT 1", e=t) or 0
    return 0


def known_to(tx, p, user_id, lab_id=None):
    """6.2r0 B-01: may this caller name this person, and so read their email and name back? A site administrator may; anyone else
    only a person they share a team with, or one already this lab's administrator or LabPortal staff. Anyone else is answered
    exactly as a person with no account, so a lab owner (every Free sign-up can make a lab) cannot walk the site's people."""
    if p.is_sysadmin or user_id == p.user_id:
        return True
    if tx.val("SELECT 1 FROM oap.memberships a JOIN oap.memberships b ON b.team_id = a.team_id WHERE a.user_id = :me "
              "AND b.user_id = :u AND NOT a.is_archived AND NOT b.is_archived LIMIT 1", me=p.user_id, u=user_id):
        return True
    return lab_id is not None and bool(tx.val(
        "SELECT 1 FROM oap.lab_admins WHERE lab_id = :l AND user_id = :u UNION ALL "
        "SELECT 1 FROM oap.lab_staff WHERE lab_id = :l AND user_id = :u LIMIT 1", l=lab_id, u=user_id))


def set_admin(tx, p, actor, lab_id, user, on):
    lab = _lab(tx, lab_id)
    if not _can_see(tx, p, lab):
        raise errors.not_found("No lab with that id")
    _manager(tx, p, lab)
    u = user_id_of(tx, user)
    if u and not known_to(tx, p, u, lab["id"]):
        u = 0                                     # 6.2r0 B-01: answered as no such person
    if not u:
        raise errors.not_found("No person with that id or email")
    if on:
        tx.run("INSERT INTO oap.lab_admins (lab_id, user_id) VALUES (:l, :u) ON CONFLICT DO NOTHING", l=lab["id"], u=u)
        audit.write(tx, actor, "lab.admin_add", target="user", new=u, detail={"lab": lab["id"]})
    else:
        tx.run("DELETE FROM oap.lab_admins WHERE lab_id = :l AND user_id = :u", l=lab["id"], u=u)
        audit.write(tx, actor, "lab.admin_remove", target="user", old=u, detail={"lab": lab["id"]})
    return _view(tx, lab)


def carry_over(tx, p, actor, body):
    """R8: carry the Studio's labs over, unchanged, as the account owner's labs. A site administrator sends
    {"labs": [{"origin": "<the old id>", "name": ..., "teams": [ids], "web_name"?: ...}]}. A lab already carried over (same
    origin) is left alone, so the call can run again. The owner is the owner of the lab's first team, else the caller. A
    team in another lab, or one that no longer exists, is skipped and listed."""
    if not p.is_sysadmin:
        raise errors.forbidden("Only a site administrator can carry labs over.")
    _writer(p)
    rows = (body or {}).get("labs") if isinstance(body, dict) else None
    if not isinstance(rows, list) or not rows:
        raise errors.bad("Incorrect value for labs: a list")
    made, kept, skipped = [], [], []
    for r in rows:
        origin = str((r or {}).get("origin") or "")[:80]
        if not origin:
            raise errors.bad("Incorrect value for labs: each needs an origin")
        have = tx.val("SELECT id FROM oap.labs WHERE origin = :g", g=origin)
        teams = [int(t) for t in (r.get("teams") or []) if str(t).isdigit()]
        if have is not None:
            kept.append({"origin": origin, "id": have})
            continue
        owner = None
        for t in teams:
            owner = tx.val("SELECT min(user_id) FROM oap.memberships WHERE team_id = :t AND is_owner", t=t)
            if owner:
                break
        base = _name(r.get("name"))
        name, n = base, 1
        while tx.val("SELECT 1 FROM oap.labs WHERE lower(name) = lower(:n)", n=name):
            n += 1
            name = "%s (%d)" % (base, n)
        web = slugify(r.get("web_name") or base) or "lab"
        w, n = web, 1
        while (len(w) < WEB_MIN or w in RESERVED or w.startswith("eln")
               or tx.val("SELECT 1 FROM oap.lab_web_names WHERE lower(web_name) = :w", w=w)):
            n += 1
            w = "%s-%d" % (web[:WEB_MAX - 4], n)
        lab = create(tx, p, actor, {"name": name, "web_name": w, "owner": owner or p.user_id, "origin": origin})
        for t in teams:
            try:
                if tx.val("SELECT 1 FROM oap.lab_teams WHERE team_id = :t", t=t):
                    raise errors.conflict("in a lab")
                add_team(tx, p, actor, lab["id"], t)
            except errors.OAPError:
                skipped.append({"origin": origin, "team": t})
        made.append({"origin": origin, "id": lab["id"], "name": name, "web_name": w})
    return {"made": made, "kept": kept, "skipped": skipped}
