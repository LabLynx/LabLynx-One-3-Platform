# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Access grants (#103 R114, R92 (3), (5), R97 (2)).

Each grant of access to a person who has none by right is ONE row of oap.access_grants: who asked, who approved (never
the same person) with the proof of the approval, the reason, the exact access and an end time set when it is made. There
is no default and no open-ended grant.

WHO. The installation's setup record (people/setup_record.py, R93 (2)) names the people the customer chose in advance:

    "access": {"requesters": [{"name": "...", "email": "...", "contact": "<a contact already on file>"}],
               "approvers":  [{"name": "...", "email": "...", "code_to": {"method": "mail", "address": "..."}}]}

A way is "mail" (the installation's own outgoing mail) or "other" (with "via", the customer's name for it; the program
OAP_GRANT_CODE_SENDER sends it, see _deliver_other). At least two approvers, each with their own way of receiving a code, and no one named as both a requester and an
approver. Without that, no grant is requested.

THE STEPS (R114 (8)), each with one named route or command:
  (a) REQUEST  POST /api/v2/oap/access-grants by a signed-in named requester; in a lockout `oap grant-request`, run by an
               operator who enters the named requester, the reason, the access and the end time after checking the
               requester's identity through a contact on file. The command's request sends a one-time code to each
               named approver's contact on file (never to one the operator chooses), and shows the operator only whether
               each was delivered.
  (b) APPROVE  POST /api/v2/oap/access-grants/{id}/approval by a signed-in named approver who isn't the requester (the
               proof records the sign-in class the provider reported, D.4714); in a lockout `oap grant-approve`, with the code the
               platform sent. The code works once, for that grant only, and expires 24 hours after it is sent.
  (c) CREATE   a grant is in force only once approved, from its start to its end time; its one key is made only by
               `oap mint-key --grant N`.
  (d) END      at the end time by itself; early by POST /api/v2/oap/access-grants/{id}/end (a site administrator) or
               `oap grant-end` (the operator). Ending needs no approval and also ends the key.
  (e) READ     GET /api/v2/oap/access-grants and GET /api/v2/oap/access-grants/{id} (site administrators), with each
               grant's uses and end; `oap grant-list` on the server, read-only and with no key text.

ON EVERY REQUEST made with a grant's key, the server decides from the stored grant (apikeys.resolve): a key whose grant
isn't approved, hasn't started, has ended or is past its end time is refused like a revoked key; a route outside the
grant's routes is refused (api/deps.py). Each use, and each refused try, is in the audit log.

THE PROOF OF APPROVAL (R114 (9)) is written by the platform in the transaction that approves: the approver's name, the
contact the code was sent to, when it was sent and when it came back, that it matched, and, for the command, the
operator's name as entered. WHAT THIS CANNOT PROVE: someone who controls the server or its mail can read the code, and
the operator's name is as entered. So it shows that a code the platform sent to the approver's contact on file came back
once, in time, and not that the named approver entered it themselves.
"""
import datetime as dt
import hashlib
import hmac
import re
import secrets

from .. import errors
from ..audit import writer as audit
from ..db import jsonb

CODE_LIFE = dt.timedelta(hours=24)
CODE_TRIES = 5                   # wrong codes before a code stops working (a resend makes a new one)
CODE_DIGITS = 8
METHODS = ("mail", "other")      # "mail": the installation's own outgoing mail (R47); "other": a way the customer names (R114 (8) (b))
MAX_ROUTES = 50
SYSTEM = audit.Actor(kind="system")
NO_RECORD = ("This installation's setup record doesn't name who may ask for access and who may approve it (#103 R93 (2), "
             "R114), so no access grant can be requested.")
PATH_RE = re.compile(r"^/api/v2/[A-Za-z0-9_{}./-]{1,200}$")
WRITE_METHODS = ("POST", "PATCH", "PUT", "DELETE")


class GrantError(Exception):
    """A refusal by a command: its words are shown to the operator."""


# ------------------------------------------------------------------------------------------------ the named people
def _norm(text):
    return str(text or "").strip().lower()


def people(record):
    """(requesters, approvers) from the setup record, checked; raises OAPError when they can't be used."""
    acc = (record or {}).get("access") if isinstance(record, dict) else None
    if not isinstance(acc, dict):
        raise errors.OAPError(503, NO_RECORD)
    req = [p for p in acc.get("requesters") or [] if isinstance(p, dict) and _norm(p.get("email"))]
    app = [p for p in acc.get("approvers") or [] if isinstance(p, dict) and _norm(p.get("email"))]
    ways = set()
    for p in app:
        to = p.get("code_to") if isinstance(p.get("code_to"), dict) else {}
        if to.get("method") not in METHODS or not _norm(to.get("address")):
            raise errors.OAPError(503, "The setup record names an approver with no way of receiving a code (%s)."
                                  % p.get("name", ""))
        if to["method"] == "other" and not str(to.get("via") or "").strip():
            raise errors.OAPError(503, "The setup record names an approver's other way of receiving a code without "
                                       "saying what it is (%s)." % p.get("name", ""))
        ways.add((to["method"], _norm(to["address"])))
    if not req or len(app) < 2 or len(ways) < len(app):
        raise errors.OAPError(503, NO_RECORD + " It needs at least one requester and two approvers, each with their own "
                                   "way of receiving a code.")
    if {_norm(p["email"]) for p in req} & {_norm(p["email"]) for p in app}:
        raise errors.OAPError(503, "The setup record names someone as both a requester and an approver (#103 R93 (2)).")
    return req, app


def _named(people_list, email):
    e = _norm(email)
    return next((p for p in people_list if _norm(p.get("email")) == e), None)


# ------------------------------------------------------------------------------------------------------ the access
def _shape(path):
    return re.sub(r"\{[^}]*\}", "{}", path)


def served_routes(app):
    """{(method, path shape)} of every route this API serves."""
    out = set()

    def walk(routes):
        for r in routes:
            inner = getattr(r, "original_router", None)
            if inner is not None:
                yield from walk(inner.routes)
            else:
                yield r
    for r in walk(app.routes):
        for m in (getattr(r, "methods", None) or set()) - {"HEAD", "OPTIONS"}:
            out.add((m, _shape(r.path)))
    return out


SETUP_WRITE_LOCK_COMMAND = "setup-write-lock-credential"      # the same name oap.cli uses (#103 R115 (4))


def check_access(tx, access, served):
    """The exact access a grant gives, checked and in one form: routes [{method, path}], scope {site: true} or
    {team: N}, and, for a key, account (the person the key is made for: their number, or their address, which is
    stored as the number). Other details (a command and what it must
    match, R114 (1)) are kept as given under details."""
    if not isinstance(access, dict):
        raise errors.bad("Incorrect value for access: an object with routes, scope and, for a key, account")
    routes = access.get("routes")
    if not isinstance(routes, list) or len(routes) > MAX_ROUTES:
        raise errors.bad("Incorrect value for access.routes: a list of at most %d {method, path}" % MAX_ROUTES)
    clean = []
    for r in routes:
        m = str((r or {}).get("method") or "").upper() if isinstance(r, dict) else ""
        p = str((r or {}).get("path") or "") if isinstance(r, dict) else ""
        if m not in ("GET",) + WRITE_METHODS or not PATH_RE.match(p):
            raise errors.bad("Incorrect value for access.routes: each is {method, path} of a published route")
        if (m, _shape(p)) not in served:
            raise errors.bad("access.routes names a route this installation doesn't serve: %s %s" % (m, p))
        if {"method": m, "path": p} not in clean:
            clean.append({"method": m, "path": p})
    scope = access.get("scope")
    if scope == {"site": True}:
        pass
    elif isinstance(scope, dict) and set(scope) == {"team"} and isinstance(scope["team"], int) \
            and not isinstance(scope["team"], bool):
        if not tx.val("SELECT 1 FROM oap.teams WHERE id = :t", t=scope["team"]):
            raise errors.bad("Incorrect value for access.scope.team: no such team")
    else:
        raise errors.bad("Incorrect value for access.scope: {\"site\": true} or {\"team\": <team number>}")
    out = {"routes": clean, "scope": scope}
    account = access.get("account")
    if isinstance(account, str):
        # #103 R92 (4), (5): in a lockout nobody can sign in to look up an account's number, so the grant may name the
        # account by its address. It must be exactly one account; the grant stores its number, as before.
        found = tx.all("SELECT id FROM oap.users WHERE lower(email) = lower(:e)", e=account.strip()) \
            if "@" in account else []
        if len(found) != 1:
            raise errors.bad("Incorrect value for access.account: the number or the address of one existing account")
        account = found[0]["id"]
    if account is not None:
        if not isinstance(account, int) or isinstance(account, bool) or \
                not tx.val("SELECT 1 FROM oap.users WHERE id = :u", u=account):
            raise errors.bad("Incorrect value for access.account: the number of an existing account")
        out["account"] = account
    if not clean and account is not None:
        raise errors.bad("A grant for a key names the routes the key may use (access.routes)")
    key_team = access.get("key_team_id")
    if key_team is not None:
        # Release row 5.12: a site-wide grant's key may name the team it belongs to (the team its writes are made in),
        # approved with the rest of the grant. Without it the key belongs to the account's lowest-numbered team.
        if scope != {"site": True} or account is None:
            raise errors.bad("Incorrect value for access.key_team_id: only a site-wide grant for a key names its key's team")
        if not isinstance(key_team, int) or isinstance(key_team, bool) or \
                not tx.val("SELECT 1 FROM oap.teams WHERE id = :t", t=key_team):
            raise errors.bad("Incorrect value for access.key_team_id: the number of an existing team")
        if not tx.val("SELECT 1 FROM oap.memberships WHERE user_id = :u AND team_id = :t AND NOT is_archived",
                      u=account, t=key_team):
            raise errors.bad("Incorrect value for access.key_team_id: the account isn't an active member of that team")
        out["key_team_id"] = key_team
    details = access.get("details")
    if details is not None:
        if not isinstance(details, dict) or len(str(details)) > 16000:
            raise errors.bad("Incorrect value for access.details: an object of what the use must match")
        if details.get("command") is not None:
            from . import provider_mfa
            # The commands a grant can name: oap provider-mfa-values (its details are checked here) and
            # setup-write-lock-credential (#103 R115 (4); the command itself checks its grant: reset, approved_by_john).
            if details["command"] not in (provider_mfa.COMMAND, SETUP_WRITE_LOCK_COMMAND):
                raise errors.bad("Incorrect value for access.details.command: the commands a grant can name are: %s, %s"
                                 % (provider_mfa.COMMAND, SETUP_WRITE_LOCK_COMMAND))
            if details["command"] == provider_mfa.COMMAND:
                try:
                    details = provider_mfa.check_details(details, clean, account)
                except ValueError as ex:
                    raise errors.bad("Incorrect value for access.%s" % ex)
        out["details"] = details
    if not clean and not details:
        raise errors.bad("A grant names its exact access: routes, or the command and the details it must match")
    return out


def _instant(text, name):
    if isinstance(text, dt.datetime):
        v = text
    else:
        try:
            v = dt.datetime.fromisoformat(str(text or "").replace("Z", "+00:00"))
        except ValueError:
            raise errors.bad("Incorrect value for %s: an ISO 8601 time with its zone" % name)
    if v.tzinfo is None:
        raise errors.bad("Incorrect value for %s: an ISO 8601 time with its zone" % name)
    return v


# --------------------------------------------------------------------------------------------------------- request
def request(tx, record, served, *, requester, via, reason, access, ends_at, starts_at=None, operator=None,
            identity_check=None, actor=SYSTEM, now=None):
    """Record a request (R114 (8) (a)); returns the grant's number. `requester` is the named requester's address."""
    now = now or tx.val("SELECT clock_timestamp()")
    req, _app = people(record)
    who = _named(req, requester)
    if who is None:
        raise errors.forbidden("Only a person the setup record names as a requester can ask for access (#103 R114 (8)).")
    reason = str(reason or "").strip()
    if not reason or len(reason) > 2000:
        raise errors.bad("Incorrect value for reason: why the access is needed, at most 2000 characters")
    if via == "command":
        operator = str(operator or "").strip()
        identity_check = str(identity_check or "").strip()
        if not operator or not identity_check:
            raise errors.bad("The command names the operator and how the requester's identity was checked")
        if _norm(operator) in (_norm(who.get("name")), _norm(who.get("email"))):
            raise errors.forbidden("The operator can't be the requester.")
    starts = _instant(starts_at, "starts_at") if starts_at else now
    ends = _instant(ends_at, "ends_at") if ends_at is not None else None
    if ends is None:
        raise errors.bad("A grant has an end time (ends_at): there is no open-ended grant (#103 R114 (1))")
    if ends <= starts or ends <= now:
        raise errors.bad("Incorrect value for ends_at: after the start and in the future")
    acc = check_access(tx, access, served)
    gid = tx.val("INSERT INTO oap.access_grants (requested_by, requested_name, requested_via, request_operator, "
                 "identity_check, reason, access, starts_at, ends_at) VALUES (:by, :name, :via, :op, :idc, :r, "
                 "CAST(:a AS jsonb), :s, :e) RETURNING id",
                 by=_norm(who["email"]), name=str(who.get("name") or who["email"]), via=via,
                 op=operator if via == "command" else None, idc=identity_check if via == "command" else None,
                 r=reason, a=jsonb(acc), s=starts, e=ends)
    audit.write(tx, actor, "access_grant.request", target="access_grant", new=gid,
                detail={"grant": gid, "requested_by": _norm(who["email"]), "via": via, "operator": operator
                        if via == "command" else None, "access": acc, "starts_at": starts.isoformat(),
                        "ends_at": ends.isoformat()})
    return gid


# ------------------------------------------------------------------------------------------------------ the codes
def _hash(salt, code):
    return hashlib.sha256(bytes(salt) + str(code).encode()).digest()


def deliver(cfg, tx, method, address, subject, text, via=None):
    """Send a code by the method the setup record names: the installation's own outgoing mail, sent at once and never
    queued, so the code is in no record. Raises on any failure; the words of the failure never hold the code."""
    if method == "other":
        return _deliver_other(cfg, address, via, subject, text)
    from .. import mail
    if method != "mail":
        raise RuntimeError("no such way of sending a code: %s" % method)
    settings = mail.settings(tx, cfg)
    mail.send(settings, mail.build(settings, address, subject, text))


def _deliver_other(cfg, address, via, subject, text):
    """Another way the customer names (R114 (8) (b)): the program the customer's installer set up for it
    (OAP_GRANT_CODE_SENDER, a path) runs once with the way's name and the contact as its two arguments and the message
    on its standard input, so the code is in no argument, environment or log. It makes no network connection here;
    what the program does is the customer's own. A missing program, a failure or a timeout is a failed delivery."""
    import subprocess
    path = ((getattr(cfg, "extra", None) or {}).get("OAP_GRANT_CODE_SENDER") or "").strip()
    if not path:
        raise RuntimeError("no program is set up for sending codes by %s (OAP_GRANT_CODE_SENDER)" % (via or "that way"))
    r = subprocess.run([path, str(via or ""), address], input=text.encode(), capture_output=True, timeout=60, check=False,
                       env={"PATH": "/usr/bin:/bin"})
    if r.returncode != 0:
        raise RuntimeError("the sending program stopped with code %d" % r.returncode)


DELIVER = deliver        # tests replace this with a stand-in; nothing else does


def _send_one(tx, cfg, approver, grant_id, purpose):
    to = approver["code_to"]
    code = "".join(secrets.choice("0123456789") for _ in range(CODE_DIGITS))
    salt = secrets.token_bytes(16)
    if grant_id is None:
        text = ("This is the setup test of how you receive access-grant codes for this LabLynx OAP installation. Your "
                "test code is %s. Give it to the operator only through the setup test command. It makes no grant."
                % code)
    else:
        text = ("A person asked for access to this LabLynx OAP installation: grant %d. If you approve it, enter this "
                "code through `oap grant-approve` with the operator: %s. It works once, for grant %d only, and expires "
                "in 24 hours. If you don't approve it, do nothing." % (grant_id, code, grant_id))
    error = None
    try:
        if to["method"] == "mail":
            DELIVER(cfg, tx, to["method"], to["address"], "LabLynx OAP access grant code", text)
        else:
            DELIVER(cfg, tx, to["method"], to["address"], "LabLynx OAP access grant code", text, via=to.get("via"))
    except Exception as ex:  # noqa: BLE001 - a failed delivery is shown and recorded, never the code
        error = ("%s: %s" % (type(ex).__name__, str(ex)))[:300].replace(code, "********")
    digest = _hash(salt, code)
    del code
    sent = tx.val("SELECT clock_timestamp()")
    cid = tx.val("INSERT INTO oap.access_grant_codes (grant_id, approver, sent_to, method, salt, code_hash, sent_at, "
                 "delivered, delivery_error, expires_at) VALUES (:g, :a, :to, :m, :salt, :h, :at, :d, :err, :exp) "
                 "RETURNING id", g=grant_id, a=_norm(approver["email"]), to=to["address"], m=to["method"], salt=salt,
                 h=digest, at=sent, d=error is None, err=error, exp=sent + CODE_LIFE)
    audit.write(tx, SYSTEM, "access_grant.code_sent", target="access_grant", new=grant_id,
                detail={"grant": grant_id, "purpose": purpose, "approver": _norm(approver["email"]),
                        "sent_to": to["address"], "method": to["method"], "delivered": error is None, "error": error})
    return {"approver": approver.get("name") or approver["email"], "sent_to": to["address"], "method": to["method"],
            "delivered": error is None, "error": error, "code_number": cid}


def send_codes(tx, cfg, record, grant_id, approver_email=None):
    """Send a one-time code for this grant to each named approver (or, for a resend, the one named), at the contact on
    file. Earlier codes for the same approver and grant stop working. Returns what the operator may see."""
    _grant_number(grant_id)
    _req, app = people(record)
    g = tx.one("SELECT requested_by, request_operator, approved_at, ended_at FROM oap.access_grants WHERE id = :g",
               g=grant_id)
    if g is None:
        raise errors.not_found("No access grant has that number.")
    if g["approved_at"] is not None or g["ended_at"] is not None:
        raise errors.conflict("That grant is already approved or ended: no code is sent.")
    out = []
    for a in app:
        if approver_email is not None and _norm(a["email"]) != _norm(approver_email):
            continue
        if _norm(a["email"]) == g["requested_by"] or _norm(g["request_operator"]) in (_norm(a.get("name")),
                                                                                      _norm(a["email"])):
            continue
        tx.run("UPDATE oap.access_grant_codes SET replaced_at = clock_timestamp() WHERE grant_id = :g AND approver = :a "
               "AND used_at IS NULL AND replaced_at IS NULL", g=grant_id, a=_norm(a["email"]))
        out.append(_send_one(tx, cfg, a, grant_id, "approval"))
    if approver_email is not None and not out:
        raise errors.forbidden("That person isn't a named approver who may approve this grant.")
    return out


def _take_code(tx, grant_id, approver_email, code):
    """The code row the code matches, used up; or None. A wrong code counts a try; five wrong tries end the code."""
    rows = tx.all("SELECT id, salt, code_hash, sent_to, sent_at, method FROM oap.access_grant_codes "
                  "WHERE grant_id IS NOT DISTINCT FROM :g AND approver = :a AND used_at IS NULL AND replaced_at IS NULL "
                  "AND delivered AND expires_at > clock_timestamp() AND tries < :n ORDER BY id DESC FOR UPDATE",
                  g=grant_id, a=_norm(approver_email), n=CODE_TRIES)
    code = str(code or "").strip()
    for r in rows:
        if code and hmac.compare_digest(bytes(r["code_hash"]), _hash(r["salt"], code)):
            tx.run("UPDATE oap.access_grant_codes SET used_at = clock_timestamp() WHERE id = :i", i=r["id"])
            r["came_back_at"] = tx.val("SELECT used_at FROM oap.access_grant_codes WHERE id = :i", i=r["id"])
            return r
    for r in rows:
        tx.run("UPDATE oap.access_grant_codes SET tries = tries + 1 WHERE id = :i", i=r["id"])
    return None


# -------------------------------------------------------------------------------------------------------- approve
def _grant_number(grant_id):
    from .principal import fits_a_table
    if not isinstance(grant_id, int) or not fits_a_table(grant_id):
        raise errors.not_found("No access grant has that number.")
    return grant_id


def _pending(tx, grant_id, now):
    _grant_number(grant_id)
    g = tx.one("SELECT * FROM oap.access_grants WHERE id = :g FOR UPDATE", g=grant_id)
    if g is None:
        raise errors.not_found("No access grant has that number.")
    if g["approved_at"] is not None:
        raise errors.conflict("That grant is already approved.")
    if g["ended_at"] is not None or g["ends_at"] <= now:
        raise errors.conflict("That grant has ended: it can't be approved.")
    return g


def signin_class(tx, cookie_value):
    """The sign-in classes the provider reported for the sign-in that opened this session, sorted, or None when no sign-in
    entry is on record for it (a session made before D.4714, or one no provider opened). Read from that sign-in's
    auth.signin audit entry by its session's reference (sessions.signin_reference). A session the hand-over opened at a
    second address (auth/handoff.py) is the same sign-in: same person, provider, name, provider session and sign-in time,
    as sessions.activity() treats it."""
    from . import sessions
    if not cookie_value:
        return None
    me = tx.one("SELECT id_hash, user_id, idp_id, saml_name_id, saml_session_index, created_at FROM oap.sessions "
                "WHERE id_hash = :h", h=sessions.hash_cookie(cookie_value))
    if me is None:
        return None
    hashes = [bytes(me["id_hash"])]
    if me["idp_id"] is not None and me["saml_name_id"] is not None:
        hashes += [bytes(r["id_hash"]) for r in tx.all(
            "SELECT id_hash FROM oap.sessions WHERE id_hash <> :h AND user_id = :u AND idp_id = :i AND saml_name_id = :n "
            "AND saml_session_index IS NOT DISTINCT FROM :s AND created_at = :c", h=me["id_hash"], u=me["user_id"],
            i=me["idp_id"], n=me["saml_name_id"], s=me["saml_session_index"], c=me["created_at"])]
    refs = [sessions.signin_reference(h) for h in hashes]
    row = tx.one("SELECT detail FROM oap.audit_events WHERE category = 'auth.signin' AND actor_user_id = :u "
                 "AND detail->>'session' = ANY(:r) ORDER BY id DESC LIMIT 1", u=me["user_id"], r=refs)
    if row is None:
        return None
    return sorted(str(c) for c in (row["detail"] or {}).get("authn_class") or [])


def _how_signed_in(classes):
    """The proof's words for the session an approval was made in: only what the provider reported (D.4714)."""
    if classes is None:
        return "signed-in session; the sign-in class is not on record for this session (#103 R95)"
    if not classes:
        return "signed-in session; the provider reported no sign-in class (#103 R95)"
    return "signed-in session; the provider reported the sign-in class %s (#103 R95)" % ", ".join(classes)


def approve_signed_in(tx, record, grant_id, principal, email, actor, cookie_value=None):
    """R114 (8) (b) by the route: a signed-in named approver who isn't the requester. The platform enforces no sign-in
    class (#103 R95, v41), so the proof records the class the provider reported for the approver's sign-in, or that none
    is on record, and never claims one (John Jones, Home task 1353 question 705, 2026-12-10; D.4714)."""
    if principal.via != "session" or principal.limit or principal.acting:
        raise errors.forbidden("An access grant is approved by a named approver in their own signed-in session.")
    _req, app = people(record)
    who = _named(app, email)
    if who is None:
        raise errors.forbidden("Only a person the setup record names as an approver can approve access (#103 R114 (8)).")
    now = tx.val("SELECT clock_timestamp()")
    g = _pending(tx, grant_id, now)
    if _norm(email) == g["requested_by"]:
        raise errors.forbidden("The person who asked for access can't approve it.")
    classes = signin_class(tx, cookie_value)
    proof = {"approver": who.get("name") or who["email"], "approver_email": _norm(who["email"]),
             "how": _how_signed_in(classes), "authn_class": classes, "user": principal.user_id,
             "approved_at": now.isoformat()}
    return _approve(tx, g, who, proof, now, actor)


def approve_with_code(tx, record, grant_id, approver_email, code, operator):
    """R114 (8) (b) by the command: the code the platform sent to that approver's contact on file. The operator can't
    approve: an approver who is the requester or the operator named in the record is refused, and so is a missing,
    wrong, used or expired code."""
    _req, app = people(record)
    who = _named(app, approver_email)
    if who is None:
        raise GrantError("Only a person the setup record names as an approver can approve access.")
    operator = str(operator or "").strip()
    if not operator:
        raise GrantError("Name the operator running this command (--operator).")
    if not str(code or "").strip():
        raise GrantError("The approval needs the code the platform sent to the approver.")
    now = tx.val("SELECT clock_timestamp()")
    try:
        g = _pending(tx, grant_id, now)
    except errors.OAPError as ex:
        raise GrantError(ex.message)
    names = (_norm(who.get("name")), _norm(who["email"]))
    if g["requested_by"] in names or _norm(g["request_operator"]) in names or _norm(operator) in names:
        raise GrantError("The approver can't be the requester or the operator.")
    hit = _take_code(tx, grant_id, who["email"], code)
    if hit is None:
        return None
    proof = {"approver": who.get("name") or who["email"], "approver_email": _norm(who["email"]),
             "how": "one-time code (oap grant-approve)", "code_sent_to": hit["sent_to"], "method": hit["method"],
             "code_sent_at": hit["sent_at"].isoformat(), "code_came_back_at": hit["came_back_at"].isoformat(),
             "matched": True, "operator": operator,
             "cannot_prove": "someone who controls the server or its mail can read the code, and the operator's name is "
                             "as entered: this shows that a code the platform sent to the approver's contact on file "
                             "came back once, in time, not that the named approver entered it themselves"}
    return _approve(tx, g, who, proof, now, SYSTEM)


def _approve(tx, g, who, proof, now, actor):
    tx.run("UPDATE oap.access_grants SET approved_by = :a, approval = CAST(:p AS jsonb), approved_at = :t WHERE id = :g",
           a=_norm(who["email"]), p=jsonb(proof), t=now, g=g["id"])
    tx.run("UPDATE oap.access_grant_codes SET replaced_at = clock_timestamp() WHERE grant_id = :g AND used_at IS NULL "
           "AND replaced_at IS NULL", g=g["id"])
    audit.write(tx, actor, "access_grant.approve", target="access_grant", new=g["id"],
                detail={"grant": g["id"], "approval": proof})
    return g["id"]


def test_code(tx, cfg, record, approver_email, code=None):
    """The setup test of R114 (8) (b): send a test code to a named approver (no code given), or check the one they
    received (code given). It makes no grant. Returns what the operator may see."""
    _req, app = people(record)
    who = _named(app, approver_email)
    if who is None:
        raise GrantError("That person isn't named as an approver in the setup record.")
    if code is None:
        tx.run("UPDATE oap.access_grant_codes SET replaced_at = clock_timestamp() WHERE grant_id IS NULL "
               "AND approver = :a AND used_at IS NULL AND replaced_at IS NULL", a=_norm(who["email"]))
        return _send_one(tx, cfg, who, None, "setup test")
    hit = _take_code(tx, None, who["email"], code)
    out = {"approver": who.get("name") or who["email"], "sent_to": hit["sent_to"] if hit else None,
           "matched": hit is not None}
    audit.write(tx, SYSTEM, "access_grant.code_test", target="access_grant",
                detail={"approver": _norm(who["email"]), "matched": hit is not None,
                        "sent_to": hit["sent_to"] if hit else None,
                        "method": hit["method"] if hit else None})
    return out


# --------------------------------------------------------------------------------------------------------------- end
def end(tx, grant_id, by, actor=SYSTEM):
    """R114 (8) (d): end a grant early; needs no approval and also ends its key. An ended grant answers as it is."""
    _grant_number(grant_id)
    g = tx.one("SELECT id, ended_at, ends_at, api_key_id FROM oap.access_grants WHERE id = :g FOR UPDATE", g=grant_id)
    if g is None:
        raise errors.not_found("No access grant has that number.")
    if g["ended_at"] is not None:
        return False
    now = tx.val("SELECT clock_timestamp()")
    at = min(now, g["ends_at"])
    tx.run("UPDATE oap.access_grants SET ended_at = :t, ended_by = :b WHERE id = :g", t=at,
           b=by if now < g["ends_at"] else "end time", g=grant_id)
    if g["api_key_id"] is not None:
        tx.run("UPDATE oap.api_keys SET revoked_at = :t WHERE id = :k AND revoked_at IS NULL", t=at, k=g["api_key_id"])
    audit.write(tx, actor, "access_grant.end", target="access_grant", new=grant_id,
                detail={"grant": grant_id, "by": by if now < g["ends_at"] else "end time", "ended_at": at.isoformat(),
                        "api_key_id": g["api_key_id"]})
    return True


def record_ends(tx):
    """Write the end of every grant whose end time has passed (the hourly job). The grant ended at its end time whether
    or not this runs: every request decides from the stored grant. This only puts the end in the audit log and
    revokes the key's row too."""
    ids = [r["id"] for r in tx.all("SELECT id FROM oap.access_grants WHERE ended_at IS NULL AND ends_at <= "
                                   "clock_timestamp() ORDER BY id LIMIT 500")]
    return sum(1 for g in ids if end(tx, g, "end time"))


# ------------------------------------------------------------------------------------------------------------- read
def in_force(g, now):
    return (g["approved_at"] is not None and g["ended_at"] is None and g["starts_at"] <= now < g["ends_at"])


def state(g, now):
    if g["ended_at"] is not None or g["ends_at"] <= now:
        return "ended"
    if g["approved_at"] is None:
        return "requested"
    return "in force" if g["starts_at"] <= now else "approved"


def _row(g, now, uses=None):
    out = {"id": g["id"], "state": state(g, now), "requested_by": g["requested_by"],
           "requested_name": g["requested_name"], "requested_via": g["requested_via"],
           "request_operator": g["request_operator"], "identity_check": g["identity_check"], "reason": g["reason"],
           "access": g["access"], "starts_at": g["starts_at"].isoformat(), "ends_at": g["ends_at"].isoformat(),
           "created_at": g["created_at"].isoformat(), "approved_by": g["approved_by"], "approval": g["approval"],
           "approved_at": g["approved_at"].isoformat() if g["approved_at"] else None, "api_key_id": g["api_key_id"],
           "ended_at": g["ended_at"].isoformat() if g["ended_at"] else
           (g["ends_at"].isoformat() if g["ends_at"] <= now else None),
           "ended_by": g["ended_by"] or ("end time" if g["ends_at"] <= now else None)}
    if uses is not None:
        out["uses"] = uses
    return out


def _uses(tx, grant_id):
    return [{"at": r["at"].isoformat(), "category": r["category"], "route": (r["detail"] or {}).get("route"),
             "status": (r["detail"] or {}).get("refused") and "refused" or "used", "api_key_id": r["api_key_id"],
             "audit_id": r["id"]}
            for r in tx.all("SELECT id, at, category, api_key_id, detail FROM oap.audit_events "
                            "WHERE category IN ('access_grant.use', 'access_grant.refused') AND target = 'access_grant' "
                            "AND new_value = :g ORDER BY id", g=str(grant_id))]


def read_one(tx, grant_id):
    _grant_number(grant_id)
    g = tx.one("SELECT * FROM oap.access_grants WHERE id = :g", g=grant_id)
    if g is None:
        raise errors.not_found("No access grant has that number.")
    return _row(g, tx.val("SELECT clock_timestamp()"), _uses(tx, grant_id))


def read_all(tx, limit=200, offset=0):
    now = tx.val("SELECT clock_timestamp()")
    return [_row(g, now) for g in tx.all("SELECT * FROM oap.access_grants ORDER BY id DESC LIMIT :l OFFSET :o",
                                         l=limit, o=offset)]


def may_read(principal):
    return bool(principal.is_sysadmin) and not principal.acting and not principal.job


# --------------------------------------------------------------------------------------------------- the grant's key
def key_grant(row, now):
    """For apikeys.resolve: None when the key isn't a grant's; else (in force?, the grant's checked routes)."""
    if row.get("grant_id") is None:
        return None
    g = {"approved_at": row["grant_approved_at"], "ended_at": row["grant_ended_at"], "starts_at": row["grant_starts_at"],
         "ends_at": row["grant_ends_at"]}
    access = row["grant_access"] or {}
    return in_force(g, now), {"id": row["grant_id"], "routes": frozenset(
        (r["method"], _shape(r["path"])) for r in (access.get("routes") or [])),
        "details": access.get("details") if isinstance(access.get("details"), dict) else None}


def route_allowed(grant, method, route_path):
    return (method.upper(), _shape(route_path or "")) in grant["routes"]


def mint_for(tx, pepper, grant_id, expect_email, name=None):
    """`oap mint-key --grant N` (R92 (5), R114 (3), (8) (c)): one key under an approved grant in force, for the account
    the grant names, ending at the grant's own end time and working only on its routes. Returns (key id, key text)."""
    from . import apikeys
    from .principal import fits_a_table
    g = tx.one("SELECT * FROM oap.access_grants WHERE id = :g FOR UPDATE", g=grant_id) if fits_a_table(grant_id) else None
    if g is None:
        raise GrantError("No access grant has that number.")
    now = tx.val("SELECT clock_timestamp()")
    if not in_force(g, now):
        raise GrantError("Grant %d isn't approved and in force: no key is made." % grant_id)
    if g["api_key_id"] is not None:
        raise GrantError("Grant %d already has its key: a grant makes one key." % grant_id)
    acc = g["access"] or {}
    user = acc.get("account")
    if not user or not acc.get("routes"):
        raise GrantError("Grant %d names no account and routes for a key." % grant_id)
    u = tx.one("SELECT email, is_sysadmin, validated, valid_until, archived_at, deleted_at FROM oap.users WHERE id = :u", u=user)
    from ..people.standing import in_standing
    if u is None or u["archived_at"] is not None or u["deleted_at"] is not None or not in_standing(u["validated"], u["valid_until"]):
        raise GrantError("The account grant %d names isn't active." % grant_id)
    if _norm(u["email"]) != _norm(expect_email):
        raise GrantError("The account grant %d names isn't %s." % (grant_id, expect_email))
    scope = acc.get("scope") or {}
    site = scope.get("site") is True
    if site and not u["is_sysadmin"]:
        raise GrantError("A site-wide key is made only for an active site administrator (#103 R92 (5)).")
    named_team = acc.get("key_team_id") if site else None
    if named_team is not None:
        team = named_team                     # the team the approved grant names for its key (release row 5.12)
    else:
        team = scope.get("team") if not site else tx.val(
            "SELECT min(team_id) FROM oap.memberships WHERE user_id = :u AND NOT is_archived", u=user)
    if team is None or not tx.val("SELECT 1 FROM oap.memberships WHERE user_id = :u AND team_id = :t "
                                  "AND NOT is_archived", u=user, t=team):
        raise GrantError("The account grant %d names has no active membership in its team." % grant_id)
    writes = any(r["method"] in WRITE_METHODS for r in acc["routes"])
    kid, key = apikeys.create(tx, pepper, user, team, name or "access grant %d" % grant_id, can_write=writes,
                              site_scope=site, expires_at=g["ends_at"])
    tx.run("UPDATE oap.access_grants SET api_key_id = :k WHERE id = :g", k=kid, g=grant_id)
    audit.write(tx, SYSTEM, "access_grant.key", team_id=team, target="access_grant", new=grant_id,
                detail={"grant": grant_id, "api_key_id": kid, "userid": user, "site_scope": site,
                        "team_id": team, "key_team_named": named_team is not None,
                        "ends_at": g["ends_at"].isoformat()})
    return kid, key
