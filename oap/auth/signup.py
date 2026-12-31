# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A person with no account who signs in gets a minimal one, when the site allows it.

TWO SITE SETTINGS DECIDE IT, both on the Sign-in providers screen:

  * saml_user_default: 1 makes the account at sign-in; anything else (0, or never set) refuses the
    person, and nothing is created.
  * saml_team_default: the number of the one team the account joins. When it names no team that
    exists, or an archived one, sign-in is refused with a message naming the setting, and nothing is
    created.

THE ACCOUNT IS MINIMAL. It takes the email address the identity provider sent, and the first and last
name when the provider's record names the attributes that carry them and the answer has them. It is a
member of that one team and no other, not a team admin or owner, not a site administrator, not
write-exempt, and it has no key. Every other saml_ setting, a team the provider sends among them, has
no effect.

AN ADDRESS ALREADY TAKEN STAYS TAKEN. An address held by an archived or deleted account never becomes a
second account: the sign-in is refused. Read-only mode does not refuse the creation, as it does not
refuse a session: it governs writes made through the API, and this is the sign-in itself.

FREE SIGN-UP (setting free_signup: off, test or on; never set means off). Off is the shipped state and keeps
everything above exactly as it is. On, a person with no account gets a NEW team of their own instead of the fixed
team: they are its owner and administrator, and its apps are the ones the site names in free_signup_apps (the product
the site offers free; the Platform names no product of its own). The new team's list is the site setting
team_apps_<team id>, written in the same transaction; the Platform has no table for it. While free_signup_apps names no
app, a Free sign-up is refused as closed (NO_APPS_HINT), so a team is never made with nothing to use. Test makes the same team
only for the addresses listed in free_signup_test_addresses and refuses every other address as if sign-up were
closed. The account, team, membership, app list and audit entries (user.create, team.create, membership.add) are
written in the one transaction the caller hands in, so a failure at any point leaves none of them. This code opens
no connection of its own: it writes only through that transaction, the Platform's own write path.

INVITATIONS (#152 R4). A sign-in started from an invitation link whose invitation this address may accept now makes the
account whatever the settings above say, with no team of its own (user.create, by "invitation"); api/sso.py accepts
the invitation in the same transaction, which adds the one membership (people/invitations.py).

GUARD RAILS (#152 R7, R18; people/freelimits.py). A Free sign-up is first held to the sign-up rate limit per network
address (source, which api/sso.py passes in) and, only when a site administrator sets one, per email domain (off as
shipped); past it the person is refused with LIMITED and
nothing is created. Its user.create row names the source and domain, which is what the limit counts. The new team gets
its own storage limit and AI setting (team_storage_mb_<id>, team_ai_<id>) copied from the site settings in the same
transaction.

The audit log records the creation (user.create) and the team (membership.add), with the sign-in's
request id, in the same transaction as the account, so a refused sign-in leaves neither.
"""
from ..audit import writer as audit
from ..people import freelimits

FREE_SIGNUP = "free_signup"
FREE_TEST_ADDRESSES = "free_signup_test_addresses"
FREE_APPS = "free_signup_apps"       # the setting: the app ids a new Free team may use, separated by commas
USER_DEFAULT = "saml_user_default"
TEAM_DEFAULT = "saml_team_default"

CLOSED = "There is no LabLynx.One account for this email address."
CLOSED_HINT = "This site does not create accounts at sign-in; ask a site administrator."
NO_APPS_HINT = ("Free sign-up names no app for a new team (the free_signup_apps setting), so no account is made; ask a "
                "site administrator.")
NO_TEAM = ("Your account cannot be created: the site setting saml_team_default names no team that exists, "
           "or names an archived team. Ask a site administrator.")
LOCKED_HINT = ("This installation is locked against changes, so no account is made at sign-in; ask a site "
               "administrator.")
RETIRED = "The account for this email address is archived or deleted, so it cannot sign in. Ask a site administrator."


class Refused(Exception):
    """The person is refused and nothing is created. hint is the second sentence an answer may carry."""

    def __init__(self, message, hint=None):
        super().__init__(message)
        self.message, self.hint = message, hint


def allowed(tx):
    """True when saml_user_default is 1."""
    v = tx.val("SELECT value FROM oap.site_config WHERE name = 'saml_user_default' AND NOT is_secret")
    return str(v or "0").strip().lower() in ("1", "true", "yes", "on")


def free_mode(tx):
    """off, test or on: the free_signup setting. Anything else, or never set, is off."""
    v = tx.val("SELECT value FROM oap.site_config WHERE name = :n AND NOT is_secret", n=FREE_SIGNUP)
    v = str(v or "off").strip().lower()
    return v if v in ("test", "on") else "off"


def _free_allowed(tx, mode, email):
    if mode == "on":
        return True
    raw = tx.val("SELECT value FROM oap.site_config WHERE name = :n AND NOT is_secret", n=FREE_TEST_ADDRESSES)
    listed = {a.strip().lower() for a in str(raw or "").replace(",", " ").split() if a.strip()}
    return str(email or "").strip().lower() in listed


def _new_team(tx, email):
    """A new team for this person with the default name "Team of <email address>", with a number added if the name is
    taken, fitted to the 120 characters a team name may have (#152 T6b). The owner may keep it or change it at once on
    the page shown right after sign-up (api/teamname.py), or later from team admin (PATCH /api/v2/teams/{id}). The
    name is never shortened to the email's domain: many people share gmail.com."""
    from ..people import admin
    room = admin.TEAM_NAME_MAX
    base = ("Team of " + str(email))[:room]
    tx.val(admin.NAME_LOCK)            # the same lock a rename takes, so a rename never takes this name at this moment
    name, n = base, 1
    while tx.val("SELECT 1 FROM oap.teams WHERE lower(name) = lower(:n)", n=name):
        n += 1
        tail = " (%d)" % n
        name = base[:room - len(tail)] + tail
    # D.5776 (#152 R6): a Free team is made not visible, so no other team's list offers it
    return tx.val("INSERT INTO oap.teams (name, visible) VALUES (:n, false) RETURNING id", n=name), name


APPS_PREFIX = "team_apps_"

# D.5771: an app is named by its own application key (the key the application presents, such as the one its ticket
# is asked for), lower case. The list is read the same however it was typed: trimmed, lower case, each once. The
# release repository names no product built on the Platform (test_neutral_vocabulary), so the site setting
# free_signup_apps must hold the application's own key, not a product word.


def canon(app):
    """An app id, trimmed and lower case."""
    return str(app or "").strip().lower()


def _split(raw):
    out = []
    for a in str(raw or "").replace(" ", ",").split(","):
        a = canon(a)
        if a and a not in out:
            out.append(a)
    return out


def own_apps(tx, team_id):
    """The list the site set for this team alone, or None (the state of every team made before Free sign-up)."""
    if team_id is None:
        return None
    raw = tx.val("SELECT value FROM oap.site_config WHERE name = :n AND NOT is_secret", n=APPS_PREFIX + str(int(team_id)))
    if raw is None:
        return None
    return _split(raw)


def _with_lab(own, lab):
    """#157 R10: a lab's apps setting narrows its teams' lists. None on either side means every app.

    #152 T23 (A6): the lab list never narrows away the application every other app is drawn in (labportal.HOST_APP).
    The lab screen does not offer it, so a lab that ticks only Stability and LabDrive (or nothing) used to leave its
    teams with no application to sign in to: every member's next sign-in stopped at a raw 403 "not switched on". It
    stays in the list whenever the team's own list has it, or the team has no list of its own (every app)."""
    if lab is None:
        return own
    from ..people.labportal import HOST_APP
    keep = [canon(a) for a in lab]
    if own is None:
        return ([HOST_APP] if HOST_APP not in keep else []) + list(keep)
    return [a for a in own if a in keep or a == HOST_APP]


def team_apps(tx, team_id):
    """The apps a team may use, as a list, or None when the site sets no list for it (every app the site offers, the
    state of every team made before Free sign-up). A Free sign-up team's list is the free_signup_apps setting's. When the
    team is in a lab that names apps (#157 R10), the team may use only those of its own list that the lab names."""
    if team_id is None:
        return None
    lab = tx.val("SELECT l.apps FROM oap.lab_teams lt JOIN oap.labs l ON l.id = lt.lab_id WHERE lt.team_id = :t",
                 t=int(team_id))
    apps = _with_lab(own_apps(tx, team_id), lab)
    from ..people import labportal          # #157 step 3, R16: LabPortal is on only for a lab that holds it (one entitlement lookup)
    return labportal.lab_apps_for(tx, team_id, apps)


def made_team(tx, user_id):
    """#152 T6b: the Free sign-up team an account made in this sign-in's transaction belongs to, or None. Such an account
    has exactly one membership, in a team with an app list (only a Free sign-up makes one). It reads no owner flag:
    sign-in never does (#103 A146)."""
    rows = tx.all("SELECT team_id FROM oap.memberships WHERE user_id = :u", u=user_id)
    if len(rows) == 1 and own_apps(tx, rows[0]["team_id"]) is not None:
        return rows[0]["team_id"]
    return None


def all_team_apps(tx):
    """{team id: [apps]} for every team the site gives a list, narrowed by its lab's apps (#157 R10), and every team of
    a lab that names apps."""
    out = {}
    for r in tx.all("SELECT name, value FROM oap.site_config WHERE name LIKE 'team\\_apps\\_%' AND NOT is_secret"):
        tail = r["name"][len(APPS_PREFIX):]
        if tail.isdigit() and r["value"] is not None:      # null: the list was removed (PATCH /config null), every app (LVF6m)
            out[int(tail)] = _split(r["value"])
    for r in tx.all("SELECT lt.team_id, l.apps FROM oap.lab_teams lt JOIN oap.labs l ON l.id = lt.lab_id "
                    "WHERE l.apps IS NOT NULL"):
        out[r["team_id"]] = _with_lab(out.get(r["team_id"]), r["apps"])
    from ..people import labportal
    return {t: labportal.lab_apps_for(tx, t, a) for t, a in out.items()}


def free_apps(tx):
    """The app ids a new Free sign-up team may use (the free_signup_apps setting), lower case, in order, each once."""
    raw = tx.val("SELECT value FROM oap.site_config WHERE name = :n AND NOT is_secret", n=FREE_APPS)
    return _split(raw)


def may_use(tx, team_id, app):
    """Whether the team may use this application: always when the site sets no list for the team."""
    apps = team_apps(tx, team_id)
    if apps is None or canon(app) in apps:
        return True
    # #157 R15: LabPortal is not an application of its own to sign in to: the product's application draws it. A lab client's team
    # lists LabPortal alone (no other app), and must still be let into the application that shows it, or the client's sign-in is
    # refused ("not switched on for your team") and never reaches LabPortal. Found by the scratch install of 12-25.
    from ..people import labportal
    return labportal.APP in apps and canon(app) == labportal.HOST_APP


def team(tx):
    """The team saml_team_default names, or None when it names no team that exists. An archived team counts as
    none: its people are archived and it is hidden, so a newcomer is not put in it."""
    raw = tx.val("SELECT value FROM oap.site_config WHERE name = 'saml_team_default' AND NOT is_secret")
    try:
        team_id = int(str(raw or "").strip())
    except ValueError:
        return None
    if team_id <= 0:
        return None
    # #157 R15: a lab's client team is joined by the lab's invitation only, never by a default or a sign-up
    return tx.val("SELECT t.id FROM oap.teams t WHERE t.id = :t AND NOT EXISTS (SELECT 1 FROM oap.team_archives a "
                  "WHERE a.team_id = t.id AND a.restored_at IS NULL) AND NOT EXISTS (SELECT 1 FROM oap.lab_teams c "
                  "WHERE c.team_id = t.id AND c.is_client)", t=team_id)


def _names(tx, login):
    """The first and last name the answer carries, by the attribute names on the provider's record."""
    row = tx.one("SELECT fname_attr, lname_attr FROM oap.idps WHERE id = :i", i=login.idp_id)
    out = []
    for attr in ((row["fname_attr"], row["lname_attr"]) if row else (None, None)):
        vals = (login.attributes or {}).get(attr, []) if attr else []
        out.append(next((v.strip() for v in vals if v and v.strip()), "")[:255])
    return out


def create(tx, login, request_id=None, locked=False, invite=None, source=None):
    """The new account's id, made for an answer whose email address no live account holds. Raises Refused. While the
    installation write lock is on, no account is made at sign-in (#103 R115 (3a)), invited or not.

    invite: the token of the invitation link the sign-in was started from (people/invitations.py, #152 R4). When it may
    be accepted by this address now, the account is made whatever the sign-up settings say, with no team of its own:
    the caller accepts the invitation in the same transaction, which makes it a member of the inviting team."""
    if locked:
        raise Refused(CLOSED, LOCKED_HINT)
    if tx.val("SELECT id FROM oap.users WHERE email = :e AND (archived_at IS NOT NULL OR deleted_at IS NOT NULL)",
              e=login.email) is not None:
        raise Refused(RETIRED)
    if invite:
        from ..people import invitations
        if invitations.usable(tx, invite, login.email):
            return _create_invited(tx, login, request_id, invitations.find(tx, invite))
    mode = free_mode(tx)
    if mode != "off":
        if not _free_allowed(tx, mode, login.email):
            raise Refused(CLOSED, CLOSED_HINT)
        if not free_apps(tx):
            raise Refused(CLOSED, NO_APPS_HINT)
        if tx.val("SELECT 1 FROM oap.users WHERE email = :e", e=login.email) is None:
            freelimits.check_signup(tx, source, login.email)      # #152 R7: raises Refused(LIMITED), nothing made
        team_id = None
    else:
        if not allowed(tx):
            raise Refused(CLOSED, CLOSED_HINT)
        team_id = team(tx)
        if team_id is None:
            raise Refused(NO_TEAM)
    first, last = _names(tx, login)
    # #103 R113 (8): while admin_validate is on, the account starts waiting for a site administrator's approval
    from ..people.standing import new_accounts_wait
    uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES (:e, :f, :l, :v) "
                 "ON CONFLICT (email) DO NOTHING RETURNING id", e=login.email, f=first, l=last,
                 v=not new_accounts_wait(tx))
    if uid is None:
        # Another sign-in for the same address made it a moment ago: that one is the account.
        uid = tx.val("SELECT id FROM oap.users WHERE email = :e AND deleted_at IS NULL AND archived_at IS NULL",
                     e=login.email)
        if uid is None:
            raise Refused(RETIRED)
        return uid
    if mode != "off":
        return _create_free(tx, login, uid, request_id, source)
    tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin, is_owner) VALUES (:u, :t, false, false)",
           u=uid, t=team_id)
    actor = audit.Actor(kind="user", user_id=uid, team_id=team_id, request_id=request_id)
    audit.write(tx, actor, "user.create", team_id=team_id, target="email", new=login.email,
                detail={"userid": uid, "by": "sign-in", "idp": login.idp_id})
    audit.write(tx, actor, "membership.add", team_id=team_id, target="team", new=team_id,
                detail={"userid": uid, "by": "sign-in"})
    return uid


def _create_invited(tx, login, request_id, inv):
    """An account for a person accepting an invitation: no team of its own; the invitation's acceptance, in this same
    transaction, adds the one membership."""
    first, last = _names(tx, login)
    uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES (:e, :f, :l, true) "
                 "ON CONFLICT (email) DO NOTHING RETURNING id", e=login.email, f=first, l=last)
    if uid is None:
        uid = tx.val("SELECT id FROM oap.users WHERE email = :e AND deleted_at IS NULL AND archived_at IS NULL",
                     e=login.email)
        if uid is None:
            raise Refused(RETIRED)
        return uid
    actor = audit.Actor(kind="user", user_id=uid, team_id=inv["team_id"], request_id=request_id)
    audit.write(tx, actor, "user.create", team_id=inv["team_id"], target="email", new=login.email,
                detail={"userid": uid, "by": "invitation", "invitation": inv["id"], "idp": login.idp_id})
    return uid


def _create_free(tx, login, uid, request_id, source=None):
    """Free sign-up: the person's own new team, owner and administrator, with the apps free_signup_apps names."""
    apps = free_apps(tx)
    team_id, name = _new_team(tx, login.email)
    tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin, is_owner) VALUES (:u, :t, true, true)",
           u=uid, t=team_id)
    tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v)", n=APPS_PREFIX + str(team_id),
           v=",".join(apps))
    limits = freelimits.stamp_new_team(tx, team_id)        # #152 R18: 1 GB and AI off as shipped, copied now
    actor = audit.Actor(kind="user", user_id=uid, team_id=team_id, request_id=request_id)
    audit.write(tx, actor, "user.create", team_id=team_id, target="email", new=login.email,
                detail={"userid": uid, "by": "free sign-up", "idp": login.idp_id, "source": source,
                        "domain": freelimits.domain_of(login.email)})
    audit.write(tx, actor, "team.create", team_id=team_id, target="name", new=name,
                detail={"userid": uid, "by": "free sign-up", "apps": apps, **limits})
    audit.write(tx, actor, "membership.add", team_id=team_id, target="team", new=team_id,
                detail={"userid": uid, "by": "free sign-up", "owner": True, "admin": True})
    return uid
