# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Guard rails on Free sign-up teams (#152 R7, R8, R9, R18): the sign-up rate limit, the storage limit and AI.

SIGN-UP RATE LIMIT (R7). A Free sign-up (auth/signup.py, free_signup at test or on) is counted against the network
address it came from and against the domain of its email address. The site settings signup_limit_address_hour,
signup_limit_address_day, signup_limit_domain_hour and signup_limit_domain_day say how many sign-ups each may make in
the last hour and the last 24 hours (0: no limit).

WHY THE DOMAIN LIMIT SHIPS OFF (John Jones 2026-12-23 3:36 PM CST: "an email address is unique and so it can sign-up
only once. What is the point of a cap. It self caps"). An email address signs up once, so each address already caps
itself. A limit per domain would refuse ordinary sign-ups once many people use the same provider (gmail.com,
outlook.com), so signup_limit_domain_hour and signup_limit_domain_day default to 0 (off). A site administrator can still
set them above 0, and then they work as before. The per-network-address limit stays on as shipped, only as protection
against one machine running a script that signs up thousands of throwaway or plus-alias addresses (jane+1@, jane+2@). The count is the Free sign-ups already made, read from the audit log
(each one's user.create row names its source and domain), so it holds across every worker and restart and needs no
table of its own. Past a limit the person sees LIMITED and nothing is created; api/sso.py writes the refusal
(signup.refused, with the address, the domain and the limit hit) in a transaction of its own, because the sign-up's
own transaction rolled back. Sign-ups by invitation and the fixed-team sign-up are not counted or limited.

STARTING LIMITS (R18). A new Free team is given its own two settings, in the sign-up transaction, copied from the site
settings at that moment: team_storage_mb_<team id> from free_storage_mb (1024, that is 1 GB, as shipped) and
team_ai_<team id> from free_ai (off as shipped). Changing a site setting therefore changes only the teams made after
it; a site administrator changes one team by changing its own setting (PATCH /api/v2/config).

STORAGE LIMIT (R8; owner pool, John Jones 2026-12-25 9:00 AM CST). A Free team (one with team_storage_mb_<id>) draws on
its owner's pool, free_owner_storage_mb (10 GB as shipped), shared by every Free team that owner has; files any member
adds count against the team's owner, and a member has space only in teams they own. A Free team with no owner keeps
team_storage_mb_<id> as its own limit. Every live and
earlier version of every file on its records counts (state 1 and 2; removed files do not). An upload or replacement that
would pass the limit is refused with FULL before its bytes are stored (when the team is already full) or before its row
is written; reading records and files is never limited. A team with no such setting (every Enterprise team, and every
team made before Free sign-up) has no limit.

AI (R9). team_ai_<id> is off for a Free team as shipped; LabLynx.One's AI features read it through the Platform API
(GET /api/v2/oap/team-apps answers it as "ai") and refuse with AI_OFF. A daily dollar cap is not built yet, so free_ai
and team_ai_<id> accept only off for now (the setting refuses anything else, naming why).
"""
import re

from .. import errors

ADDRESS_HOUR, ADDRESS_DAY = "signup_limit_address_hour", "signup_limit_address_day"
DOMAIN_HOUR, DOMAIN_DAY = "signup_limit_domain_hour", "signup_limit_domain_day"
FREE_STORAGE, FREE_AI = "free_storage_mb", "free_ai"
FREE_OWNER_STORAGE = "free_owner_storage_mb"     # one pool per team owner, across every Free team they own
TEAM_STORAGE, TEAM_AI = "team_storage_mb_", "team_ai_"
NAMES = (ADDRESS_HOUR, ADDRESS_DAY, DOMAIN_HOUR, DOMAIN_DAY, FREE_STORAGE, FREE_AI, FREE_OWNER_STORAGE)
WHOLE_NUMBERS = (ADDRESS_HOUR, ADDRESS_DAY, DOMAIN_HOUR, DOMAIN_DAY, FREE_STORAGE, FREE_OWNER_STORAGE)
DEFAULTS = {ADDRESS_HOUR: "5", ADDRESS_DAY: "20", DOMAIN_HOUR: "0", DOMAIN_DAY: "0", FREE_STORAGE: "1024",
            FREE_AI: "off", FREE_OWNER_STORAGE: "10240"}
TEAM_APPS = "team_apps_"         # D.5772: a site administrator widens (or clears) one team's app list; no team can
PER_TEAM = re.compile(r"^(team_storage_mb_|team_ai_|team_apps_)[1-9][0-9]{0,9}$")
_APP_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
MB = 1024 * 1024

LIMITED = ("Too many sign-ups have come from your network or your email domain in a short time, so this account was "
           "not created. Try again later, or contact LabLynx sales.")    # the domain words stay: a site may set one
FULL = ("Your team has used all of its %s of storage, so this file cannot be added. Your records and files stay "
        "readable. Remove files you no longer need, or contact LabLynx sales to upgrade to Enterprise.")
FULL_POOL = ("The team owner's %s of storage, shared by every team they own, is used up, so this file cannot be added. "
             "Records and files stay readable. Remove files no longer needed, or contact LabLynx sales to upgrade to "
             "Enterprise.")
AI_OFF = "AI features are not included in your team's Free edition. Contact LabLynx sales to upgrade to Enterprise."
AI_CAP_NOT_BUILT = ("Incorrect value for %s: give off. AI with a daily dollar cap on Free teams is not available yet "
                    "(#152 R9).")


def _setting(tx, name):
    v = tx.val("SELECT value FROM oap.site_config WHERE name = :n AND NOT is_secret", n=name)
    return DEFAULTS.get(name) if v is None else v


def _whole(tx, name):
    try:
        return max(0, int(str(_setting(tx, name) or "0").strip()))
    except ValueError:
        return int(DEFAULTS.get(name, "0"))


def domain_of(email):
    return str(email or "").rsplit("@", 1)[-1].strip().lower()


# ------------------------------------------------------------------------------------------ settings
def check_value(name, v):
    """The value to store for one of these settings (a whole number, or off), or errors.bad naming what is wrong."""
    base = name if name in NAMES else (TEAM_STORAGE if name.startswith(TEAM_STORAGE) else
                                       TEAM_APPS if name.startswith(TEAM_APPS) else TEAM_AI)
    if v is None:
        return None
    if base == TEAM_APPS:
        from ..auth import signup
        out = []
        for a in str(v).replace(",", " ").split():
            a = signup.canon(a)
            if not _APP_ID.match(a):
                raise errors.bad("Incorrect value for %s: %s is not an app id" % (name, a[:64]))
            if a not in out:
                out.append(a)
        if not out:
            raise errors.bad("Incorrect value for %s: name at least one app id (send null to remove the list, which "
                             "gives the team every app)" % name)
        return ",".join(out)
    if base in WHOLE_NUMBERS or base == TEAM_STORAGE:
        s = str(v).strip()
        if not s.isdecimal():
            what = "megabytes" if base in (FREE_STORAGE, TEAM_STORAGE, FREE_OWNER_STORAGE) else "sign-ups"
            raise errors.bad("Incorrect value for %s: give a whole number of %s, 0 or more" % (name, what))
        if base in (FREE_STORAGE, TEAM_STORAGE, FREE_OWNER_STORAGE) and int(s) < 1:
            raise errors.bad("Incorrect value for %s: give a whole number of megabytes, 1 or more" % name)
        return str(int(s))
    if str(v).strip().lower() != "off":
        raise errors.bad(AI_CAP_NOT_BUILT % name)
    return "off"


def is_per_team(name):
    return bool(PER_TEAM.match(str(name)))


# ------------------------------------------------------------------------------------ sign-up limit
def check_signup(tx, source, email):
    """Raises signup.Refused(LIMITED) with .audit set when this Free sign-up would pass a limit. Takes a lock held to
    COMMIT so two sign-ups at once cannot both take the last place."""
    from ..auth import signup
    tx.val("SELECT pg_advisory_xact_lock(hashtext('oap.free_signup.limit'))")
    domain = domain_of(email)
    checks = ((ADDRESS_HOUR, "source", source, "1 hour"), (ADDRESS_DAY, "source", source, "24 hours"),
              (DOMAIN_HOUR, "domain", domain, "1 hour"), (DOMAIN_DAY, "domain", domain, "24 hours"))
    for name, key, val, window in checks:
        limit = _whole(tx, name)
        if not limit or not val:
            continue
        made = tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'user.create' AND at > now() - "
                      "CAST(:w AS interval) AND detail->>'by' = 'free sign-up' AND detail->>:k = :v",
                      w=window, k=key, v=val)
        if made >= limit:
            refusal = signup.Refused(LIMITED)
            refusal.audit = {"source": source, "domain": domain, "email": str(email or "")[:255], "limit": name,
                             "allowed": limit, "made": int(made), "window": window}
            raise refusal


# ------------------------------------------------------------------------------------ a new free team
def stamp_new_team(tx, team_id):
    """The new Free team's own storage limit and AI setting, copied from the site settings now. Returns them."""
    storage = str(_whole(tx, FREE_STORAGE) or DEFAULTS[FREE_STORAGE])
    ai = "off"              # free_ai accepts only off until the daily cap is built (#152 R9): never more than off
    tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v)", n=TEAM_STORAGE + str(int(team_id)), v=storage)
    tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v)", n=TEAM_AI + str(int(team_id)), v=ai)
    return {"storage_mb": int(storage), "ai": ai}


# ------------------------------------------------------------------------------------------ storage
# OWNER POOL (John Jones 2026-12-25 9:00 AM CST): a Free team's storage comes from its OWNER's pool,
# free_owner_storage_mb (10240, that is 10 GB, as shipped), shared by every Free team that person owns, however many.
# Files any member adds to a team count against that team's owner; a member gets space only in teams they own. A Free
# team is still one with its own team_storage_mb_<id> (only Free sign-up makes it); that per-team figure now applies
# only to a Free team with no owner. Enterprise teams have no limit.
def _per_team_limit(tx, team_id):
    v = tx.val("SELECT value FROM oap.site_config WHERE name = :n AND NOT is_secret", n=TEAM_STORAGE + str(int(team_id)))
    if v is None:
        return None
    try:
        return int(str(v).strip()) * MB
    except ValueError:
        return int(DEFAULTS[FREE_STORAGE]) * MB          # a broken value never lifts the limit


def team_owner(tx, team_id):
    """The team's owner (the lowest user id when more than one is flagged), or None."""
    return tx.val("SELECT min(user_id) FROM oap.memberships WHERE team_id = :t AND is_owner", t=int(team_id))


def owner_free_teams(tx, owner):
    """Every Free team (one with a team_storage_mb_<id> setting) whose owner is this person."""
    free = set()
    for r in tx.all("SELECT name FROM oap.site_config WHERE name LIKE 'team\\_storage\\_mb\\_%' AND NOT is_secret"):
        tail = r["name"][len(TEAM_STORAGE):]
        if tail.isdigit():
            free.add(int(tail))
    if not free:
        return []
    rows = tx.all("SELECT m.team_id FROM oap.memberships m WHERE m.is_owner AND m.team_id = ANY(CAST(:ids AS int[])) "
                  "GROUP BY m.team_id HAVING min(m.user_id) = :u", ids=sorted(free), u=int(owner))
    return sorted(int(r["team_id"]) for r in rows)


def _team_bytes(tx, team_ids):
    if not team_ids:
        return 0
    return int(tx.val("SELECT coalesce(sum(u.size), 0) FROM oap.uploads u JOIN oap.records r ON r.rid = u.rid "
                      "WHERE r.team_id = ANY(CAST(:t AS int[])) AND u.state IN (1, 2)", t=sorted(team_ids)))


def welcome_bytes(tx, lab_id=None, owner=None):
    """Bytes of Welcome page files (oap.lab_welcome_files, no new table): one lab's, or every lab one person owns."""
    if lab_id is not None:
        return int(tx.val("SELECT coalesce(sum(size), 0) FROM oap.lab_welcome_files WHERE lab_id = :l", l=int(lab_id)))
    return int(tx.val("SELECT coalesce(sum(f.size), 0) FROM oap.lab_welcome_files f JOIN oap.labs l ON l.id = f.lab_id "
                      "WHERE l.owner_id = :o", o=int(owner)))


def storage(tx, team_id):
    """(limit bytes or None, used bytes, scope 'owner' | 'team' | None, owner user id or None) for one team."""
    if team_id is None:
        return None, 0, None, None
    per_team = _per_team_limit(tx, team_id)
    if per_team is None:
        return None, _team_bytes(tx, [int(team_id)]), None, None
    owner = team_owner(tx, team_id)
    if owner is None:
        return per_team, _team_bytes(tx, [int(team_id)]), "team", None
    pool = (_whole(tx, FREE_OWNER_STORAGE) or int(DEFAULTS[FREE_OWNER_STORAGE])) * MB
    # #157 A10: the Welcome page files of the labs this person owns draw on the same pool
    return pool, _team_bytes(tx, owner_free_teams(tx, owner)) + welcome_bytes(tx, owner=owner), "owner", int(owner)


def storage_limit(tx, team_id):
    """The storage limit in bytes that applies to the team (its owner's pool), or None when it has none (Enterprise)."""
    return storage(tx, team_id)[0]


def storage_used(tx, team_id):
    """The bytes counted against that limit: every Free team of the owner (or the team alone, with no limit or owner)."""
    return storage(tx, team_id)[1]


def _words(limit):
    return ("%g GB" % (limit / (1024.0 * MB))) if limit >= 1024 * MB else ("%g MB" % (limit / float(MB)))


def check_storage(tx, team_id, adding=0):
    """Refuses (413) when the team has a limit and `adding` more bytes would pass it (or it is already full)."""
    limit, used, scope, _owner = storage(tx, team_id)
    if limit is None:
        return
    if used + int(adding or 0) > limit or (not adding and used >= limit):
        words = FULL_POOL if scope == "owner" else FULL
        raise errors.OAPError(413, words % _words(limit), "used %d of %d bytes" % (used, limit))


# ------------------------------------------------------------------------------------------ AI and reading
def team_ai(tx, team_id):
    """off when the team's AI is off; None when the team has no AI setting (the site's own AI switches decide)."""
    if team_id is None:
        return None
    v = tx.val("SELECT value FROM oap.site_config WHERE name = :n AND NOT is_secret", n=TEAM_AI + str(int(team_id)))
    return None if v is None else ("off" if str(v).strip().lower() == "off" else str(v).strip())


def all_team_ai(tx):
    out = {}
    for r in tx.all("SELECT name, value FROM oap.site_config WHERE name LIKE 'team\\_ai\\_%' AND NOT is_secret"):
        tail = r["name"][len(TEAM_AI):]
        if tail.isdigit():
            out[int(tail)] = "off" if str(r["value"] or "").strip().lower() == "off" else str(r["value"]).strip()
    return out


def limits(tx, team_id):
    """What a team's member is shown: storage limit and use in bytes (limit null: none) and AI (null: the site's)."""
    lim, used, scope, _owner = storage(tx, team_id)
    return {"storage_limit_bytes": lim, "storage_limit": _words(lim) if lim else None,
            "storage_used_bytes": used if team_id is not None else 0, "storage_scope": scope,
            "ai": team_ai(tx, team_id)}


# ------------------------------------------------------------------------------------------ the plan, for team admin
PLAN_FREE = "Teams, Free"


def all_plans(tx, team_ids=None):
    """D.5773 (#152 R1, R8): {team id: {plan, storage_limit, storage_limit_bytes, storage_used_bytes, storage_scope}} for
    every Free team (one with a storage setting; an Enterprise team, and a team made before Free sign-up, has none and is
    not named). The figures are the owner's pool across every Free team that owner has (scope 'owner'), or the team's own
    for a Free team with no owner (scope 'team'). team_ids narrows the answer to those teams."""
    out = {}
    for r in tx.all("SELECT name FROM oap.site_config WHERE name LIKE 'team\\_storage\\_mb\\_%' AND NOT is_secret"):
        tail = r["name"][len(TEAM_STORAGE):]
        if not tail.isdigit() or (team_ids is not None and int(tail) not in team_ids):
            continue
        lim, used, scope, _owner = storage(tx, int(tail))
        out[int(tail)] = {"plan": PLAN_FREE, "storage_limit_bytes": lim, "storage_limit": _words(lim) if lim else None,
                          "storage_used_bytes": used, "storage_scope": scope}
    return out
