# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The account and sign-in list of the installation write lock (#103 R115 (3a), C42, C55).

While the lock is on, customer records stay locked, and only these changes work, each with its usual permission, and
each checked as a WHOLE request: one that also holds any other field, action or setting is refused and changes nothing.

  (a) USR-04's action validate (approving an account) and its field valid_until, and X-62 (refusing an account).
  (b) CFG-02 for the idle limit and the total limit of R42 (autologout_time, cookie_validity_time) and no other setting.
  (c) The sign-in provider routes IDP-02, IDP-04, IDP-05, IDP-07, IDP-08 and IDP-09; R93 still applies.
  (d) KEY-03, revoking an API key, only by a signed-in site administrator, for any key, their own included.
  (e) For the lockout procedure's exact steps only, and only with a key made under an access grant (R92 (5)) whose
      approved routes include them: USR-04's field is_sysadmin, USR-04's field email (an active administrator's), and
      USR-03 (a replacement account, an ordinary user in one team). The grant names each change under
      access.details.lockout, and the request must match one of them exactly (R114 (1)):
          {"route": "USR-04", "user": N, "field": "is_sysadmin" | "email", "value": ...}
          {"route": "USR-03", "email": "...", "firstname": "...", "lastname": "...", "team": N}

(a) to (d) need a site administrator in their own signed-in session. A grant's key can do only (e)'s changes. The routes
of (3a) work only while read_only is off (R115 (8)).

(a)'s refusal of an account is X-62 (R113). NOT BUILT HERE (owed): (e)'s use of (c)'s
provider routes to replace a failed provider (C55), which needs the grant's provider details and the customer's
confirmation; a grant key's use of (c) is refused until then.
"""
from .. import errors, writelock
from ..people import site as site_mod

R42_LIMITS = frozenset(("autologout_time", "cookie_validity_time"))
CFG_EXTRA = frozenset(("confirm_open_sessions",))


def _refused(c, why):
    from ..audit import writer as audit
    try:
        with c.pool.tx() as tx:
            audit.write(tx, c.actor, "write_lock.refused", target="write_lock",
                        detail={"route": getattr(c.request.state, "write_lock_route", None), "why": why})
    except Exception:  # noqa: BLE001 - the refusal stands whether or not its entry was saved
        pass
    return errors.forbidden(writelock.LOCKED_MESSAGE, why)


def _base(c):
    with c.pool.tx(readonly=True) as tx:
        if site_mod.read_only_on(tx):
            raise errors.forbidden(errors.READ_ONLY_MESSAGE)


def own_admin_session(p):
    """A site administrator in their own signed-in session: no key, no application, no grant."""
    return p.via == "session" and p.is_sysadmin and not p.acting and not p.limit and not p.app_session \
        and p.grant is None and p.api_key_id is None


def _need_admin_session(c):
    if not own_admin_session(c.principal):
        raise _refused(c, "While the lock is on, only a site administrator in their own signed-in session can make "
                          "this change.")


def _lockout(p):
    details = (p.grant or {}).get("details") if isinstance(p.grant, dict) else None
    items = (details or {}).get("lockout") if isinstance(details, dict) else None
    return [x for x in items or [] if isinstance(x, dict)]


def usr04(c, body, kw):
    """(a), or (e) with a grant's key."""
    _base(c)
    p = c.principal
    if not isinstance(body, dict) or not body:
        raise _refused(c, "Nothing this request asks for is allowed while the lock is on.")
    if p.grant is not None:
        if len(body) != 1:
            raise _refused(c, "A grant's key may change one field per request while the lock is on.")
        field, value = next(iter(body.items()))
        try:
            user = int(kw.get("user"))
        except (TypeError, ValueError):
            raise _refused(c, "The grant doesn't name this change.")
        if field not in ("is_sysadmin", "email"):
            raise _refused(c, "A grant's key may change only is_sysadmin or email while the lock is on.")
        if not any(x.get("route") == "USR-04" and x.get("user") == user and x.get("field") == field
                   and x.get("value") == value for x in _lockout(p)):
            raise _refused(c, "The grant doesn't name this change: the person, the field and the new value must match.")
        if field == "email":
            with c.pool.tx(readonly=True) as tx:
                ok = tx.val("SELECT 1 FROM oap.users WHERE id = :u AND is_sysadmin AND validated AND archived_at IS NULL "
                            "AND deleted_at IS NULL", u=user)
            if not ok:
                raise _refused(c, "Only an active administrator's address can be corrected while the lock is on.")
        return
    _need_admin_session(c)
    extra = set(body) - {"action", "valid_until"}
    if extra or ("action" in body and body["action"] != "validate"):
        raise _refused(c, "While the lock is on, only approving an account (action validate) and its valid_until "
                          "can be changed, each alone or together, and nothing else in the same request.")


def refuse(c, body, kw):
    """(a): refusing an account (R113), by a site administrator in their own signed-in session, with nothing but its reason."""
    _base(c)
    _need_admin_session(c)
    if isinstance(body, dict) and set(body) - {"reason"}:
        raise _refused(c, "While the lock is on, refusing an account takes only its reason, and nothing else in the same "
                          "request.")


def usr03(c, body, kw):
    """(e): the replacement account, with a grant's key only, exactly as the grant names it."""
    _base(c)
    p = c.principal
    if p.grant is None:
        raise _refused(c, "While the lock is on, an account is made only for the lockout procedure, with a key made "
                          "under an access grant.")
    if not isinstance(body, dict):
        raise _refused(c, "The grant doesn't name this account.")
    want = {k: body.get(k) for k in ("email", "firstname", "lastname", "team")}
    if set(body) - {"email", "firstname", "lastname", "team", "usergroup"} or body.get("usergroup", 4) not in (4, "4"):
        raise _refused(c, "The replacement account is an ordinary user in one team, with nothing else in the request.")
    if not any(x.get("route") == "USR-03" and all(x.get(k) == v for k, v in want.items()) for x in _lockout(p)):
        raise _refused(c, "The grant doesn't name this account: its address, names and team must match.")


def cfg02(c, body, kw):
    """(b): the idle and total limits of R42 only."""
    _base(c)
    _need_admin_session(c)
    if not isinstance(body, dict) or not (set(body) & R42_LIMITS) or set(body) - R42_LIMITS - CFG_EXTRA:
        raise _refused(c, "While the lock is on, only the idle limit (autologout_time) and the total limit "
                          "(cookie_validity_time) can be changed, with nothing else in the same request.")


def idp(c, body, kw):
    """(c): the sign-in provider routes, by a site administrator in their own session. R93's check still applies in the
    route itself."""
    _base(c)
    _need_admin_session(c)


def key03(c, body, kw):
    """(d): revoking an API key, only by a signed-in site administrator, any key, their own included."""
    _base(c)
    _need_admin_session(c)


def keep_read_only_request(c, body, kw):
    """X-22 is locked. If the request would turn read_only on and is refused only because the lock is on, the request is
    kept, and read_only is turned on the moment the lock ends, before any save (R115 (8))."""
    on = isinstance(body, dict) and str(body.get("read_only", "")).strip().lower() in ("1", "true")
    if on and c.principal.is_sysadmin and c.principal.can_write:
        writelock.want_read_only(c.pool, c.actor)
        raise _refused(c, "Read-only will be turned on the moment the lock ends, before any save.")
    raise _refused(c, "The write policy can't be changed while the lock is on.")
