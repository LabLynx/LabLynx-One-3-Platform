# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""API keys.

A key is 'oap_<id>_<43 url-safe characters>' and is shown once, when it is made. A key minted under the
former prefix still works until the date in settings.OLD_NAMES_UNTIL (api/old_names.py). The database
keeps only HMAC-SHA256(pepper, key) in oap.api_keys.hash: the key text is never stored, logged or
returned again. The pepper is a file readable only by the service user (OAP_API_KEY_PEPPER_FILE).
A key is bound to a team (where it creates) and is read-only unless can_write.

Keys carried from 2.x keep working. Such a key is '<id>-<secret>' and arrives as 2.x's bcrypt
of the secret (hash_scheme 'legacy-bcrypt'; bcrypt reads at most 72 bytes, as 2.x's does). The
first time it is presented it is checked with bcrypt and then stored as LabLynx OAP's own HMAC-SHA256 of
the whole key text, so bcrypt runs once per key; the bcrypt hash it came from is kept in
migrated_hash, so the sync still sees the row 2.x holds.
"""
import hashlib
import hmac
import os
import re
import secrets

from . import principal as _principal

KEY_RE = re.compile(r"^oap_(\d{1,10})_([A-Za-z0-9_-]{43})$")
LEGACY_RE = re.compile(r"^(\d{1,10})-([0-9A-Za-z]{20,256})$")      # a key carried from 2.x
# The Host's key on a client's server: 64 hex characters the server's provisioning makes (OAP_HOST_KEY), registered at
# start by oap/start.py. It names no id, so it is found by its HMAC, and only among keys limited to the Host's role.
HOST_KEY_RE = re.compile(r"^[0-9a-f]{64}$")


class PepperMissing(Exception):
    pass


def read_pepper(path):
    try:
        with open(path, "rb") as fh:
            data = fh.read().strip()
    except OSError:
        raise PepperMissing("the API key pepper file cannot be read")
    if len(data) < 32:
        raise PepperMissing("the API key pepper file is too short")
    return data


# The pepper's check value. The Platform keeps HMAC-SHA256(pepper, PEPPER_CHECK_TEXT) in oap.site_config
# under PEPPER_CHECK, made the first time it starts with a pepper, and compares it on every start and every health answer.
# A pepper put back wrong, or replaced, then reads 'replaced' instead of ok, so every key it refuses has a visible cause.
# The pepper itself is never stored; the check value cannot be turned back into it, and it is never shown in the site's
# settings or answered by any route. `oap accept-pepper` records the current pepper's value after a deliberate change.
PEPPER_CHECK = "api_key_pepper_check"
PEPPER_CHECK_TEXT = b"LabLynx.One Platform API key pepper check, v1"
PEPPER_REPLACED = "replaced: API keys made under the earlier pepper are refused until they are made again"
# The one sentence every refused key gets, whatever the key: it says nothing about whether that key exists.
KEY_REFUSED_WHY = ("The key is wrong or revoked, its account is closed, or this server's API key pepper has been changed "
                   "since the key was made, which invalidates every key made before the change. Ask a site administrator.")


def pepper_check_value(pepper):
    return hmac.new(pepper, PEPPER_CHECK_TEXT, hashlib.sha256).hexdigest()


def pepper_state(pool, pepper):
    """'ok' when the stored check value is this pepper's (recording it when none is stored yet), else PEPPER_REPLACED."""
    want = pepper_check_value(pepper)
    with pool.tx(readonly=True) as tx:
        have = tx.val("SELECT value FROM oap.site_config WHERE name = :n AND NOT is_secret", n=PEPPER_CHECK)
    if have is None:
        with pool.tx() as tx:
            tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v) ON CONFLICT (name) DO NOTHING",
                   n=PEPPER_CHECK, v=want)
            have = tx.val("SELECT value FROM oap.site_config WHERE name = :n AND NOT is_secret", n=PEPPER_CHECK)
    return "ok" if have is not None and hmac.compare_digest(str(have), want) else PEPPER_REPLACED


def accept_pepper(pool, pepper):
    """Record the current pepper's check value (after a deliberate change). Returns True when it differed."""
    from ..audit import writer as audit
    want = pepper_check_value(pepper)
    with pool.tx() as tx:
        have = tx.val("SELECT value FROM oap.site_config WHERE name = :n", n=PEPPER_CHECK)
        if have == want:
            return False
        tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v) ON CONFLICT (name) DO UPDATE SET value = :v, "
               "updated_at = now()", n=PEPPER_CHECK, v=want)
        audit.write(tx, audit.Actor(kind="system"), "config.update", target=PEPPER_CHECK,
                    detail={"by": "oap accept-pepper", "had_one": have is not None})
        return True


def make_pepper_file(path):
    """Create a pepper file (0600) if none exists. Returns True when it made one."""
    if os.path.exists(path):
        return False
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(secrets.token_urlsafe(48).encode())
    return True


def digest(pepper, key):
    return hmac.new(pepper, key.encode("utf-8"), hashlib.sha256).hexdigest()


def create(tx, pepper, user_id, team_id, name, can_write=False, site_scope=False, expires_at=None):
    """Make a key and return (id, key text). The caller shows the text once and forgets it. expires_at (an aware
    datetime, or None for no end) is when the key stops working; people/me.py gives every key a person makes one."""
    kid = tx.val("SELECT nextval(pg_get_serial_sequence('oap.api_keys', 'id'))")
    key = "oap_%d_%s" % (kid, secrets.token_urlsafe(32)[:43].ljust(43, "A"))
    tx.run("INSERT INTO oap.api_keys (id, user_id, team_id, name, hash_scheme, hash, can_write, site_scope, expires_at) "
           "VALUES (:id, :u, :t, :n, 'hmac-sha256', :h, :w, :s, :e)",
           id=kid, u=user_id, t=team_id, n=name, h=digest(pepper, key), w=bool(can_write), s=bool(site_scope),
           e=expires_at)
    return kid, key


def from_header(value):
    """The key from an Authorization header: the raw key or 'Bearer <key>'."""
    if not value:
        return None
    v = value.strip()
    if v[:7].lower() == "bearer ":
        v = v[7:].strip()
    return v or None


def _legacy_ok(secret, stored):
    """2.x's check: bcrypt of the secret, of which bcrypt reads at most 72 bytes."""
    import bcrypt
    h = stored or ""
    if h.startswith("$2y$"):                 # PHP's name for the same bcrypt
        h = "$2b$" + h[4:]
    try:
        return bcrypt.checkpw(secret.encode("utf-8")[:72], h.encode("ascii"))
    except ValueError:
        return False


def key_limit(tx, key_id):
    return tx.one("SELECT role, app, unit, act_for_scope FROM oap.key_limits WHERE api_key_id = :k", k=key_id)


# One question, so every reason for no is the same no. A session counts in any team and is only read: acting must not
# keep it alive, or a stolen key could act for that person forever.
_MAY_BE_NAMED = """
SELECT 1 FROM oap.users u
  JOIN oap.memberships m ON m.user_id = u.id AND m.team_id = :team AND NOT m.is_archived
 WHERE u.id = :person AND u.validated AND u.archived_at IS NULL AND u.deleted_at IS NULL
   AND NOT EXISTS (SELECT 1 FROM oap.api_keys k JOIN oap.key_limits l ON l.api_key_id = k.id WHERE k.user_id = u.id)
   AND EXISTS (SELECT 1 FROM oap.sessions s WHERE s.user_id = u.id AND s.revoked_at IS NULL AND s.expires_at > now())
"""


def acting_as(tx, key, person, team):
    """The Principal of the person an application's key names, or None. It holds the person's rights, limited by the
    key's can_write, and no site administrator's powers even when the person has them. A person's exemption from read-only
    mode is for what they do in person, so it does not come along. The key's id and limit stay on
    it, so the audit row names the key and the application along with the person. A team-scope key holds only what the
    person holds in the team named, and is confined to it: see only_team. A site-scope key keeps all their memberships."""
    if person < 1 or team < 1 or (key.limit["act_for_scope"] == "team" and team != key.team_id):
        return None
    if tx.val(_MAY_BE_NAMED, person=person, team=team) is None:
        return None
    named = _principal.load(tx, person, team, api_key_id=key.api_key_id, can_write=key.can_write, via="apikey", limit=key.limit,
                            acting=True)
    if named is None:
        return None
    limited = {"is_sysadmin": False, "site_scope": False, "write_exempt": False}
    if key.limit["act_for_scope"] == "team":
        groups = tx.all("SELECT id FROM oap.team_groups WHERE team_id = :t AND id = ANY(CAST(:g AS int[]))", t=team, g=sorted(named.group_ids))
        limited.update(only_team=team, member_teams=frozenset((team,)), admin_teams=named.admin_teams & {team},
                       group_ids=frozenset(g["id"] for g in groups))
    return _principal.Principal(**{**named.__dict__, **limited})


def resolve(tx, pepper, key, also=None):
    """A Principal for a presented key, or None. Constant-time comparison of the stored HMAC. The HMAC
    covers the whole key text, prefix included, so a key cannot be presented under another prefix.
    `also` is one more pattern to accept, with KEY_RE's two groups: the former prefix, for as long as
    old_names.old_key_re says it is honored."""
    m = KEY_RE.match(key or "") or (also.match(key or "") if also else None)
    legacy = None if m else LEGACY_RE.match(key or "")
    if not m and not legacy:
        if not HOST_KEY_RE.match(key or ""):
            return None
        row = tx.one("SELECT k.id, k.user_id, k.team_id, k.hash, k.hash_scheme, k.can_write, k.site_scope, k.revoked_at, "
                     "k.last_used_at, (k.expires_at IS NOT NULL AND k.expires_at <= now()) AS expired FROM oap.api_keys k JOIN oap.key_limits l ON l.api_key_id = k.id AND l.role = 'host' "
                     "WHERE k.hash = :h AND k.hash_scheme = 'hmac-sha256' AND k.revoked_at IS NULL", h=digest(pepper, key))
    else:
        # The key's access grant, if it was made under one, in the same read (#103 R114 (2)): every request decides
        # from the stored grant, so a grant ends at its end time with nothing swept.
        row = tx.one("SELECT k.id, k.user_id, k.team_id, k.hash, k.hash_scheme, k.can_write, k.site_scope, k.revoked_at, "
                     "k.last_used_at, (k.expires_at IS NOT NULL AND k.expires_at <= now()) AS expired, g.id AS grant_id, "
                     "g.approved_at AS grant_approved_at, g.ended_at AS grant_ended_at, g.starts_at AS grant_starts_at, "
                     "g.ends_at AS grant_ends_at, g.access AS grant_access, clock_timestamp() AS now "
                     "FROM oap.api_keys k LEFT JOIN oap.access_grants g ON g.api_key_id = k.id "
                     "WHERE k.id = :id", id=int((m or legacy).group(1)))
    # A key past its end is refused exactly as a revoked one (security code review of 3.0.2, F-018's remainder).
    if row is None or row["revoked_at"] is not None or row["expired"]:
        return None
    grant = None
    if row.get("grant_id") is not None:
        from . import grants
        in_force, grant = grants.key_grant(row, row["now"])
        if not in_force:
            return None
    if row["hash_scheme"] == "legacy-bcrypt":
        if not legacy or not _legacy_ok(legacy.group(2), row["hash"]):
            return None
        # first use: store it in LabLynx OAP's own form, once, and keep the hash it came from
        tx.run("UPDATE oap.api_keys SET hash = :h, hash_scheme = 'hmac-sha256', migrated_hash = :old "
               "WHERE id = :id AND hash = :old AND hash_scheme = 'legacy-bcrypt'",
               h=digest(pepper, key), old=row["hash"], id=row["id"])
    elif row["hash_scheme"] != "hmac-sha256" or not hmac.compare_digest(row["hash"], digest(pepper, key)):
        return None
    p = _principal.load(tx, row["user_id"], row["team_id"], api_key_id=row["id"], can_write=bool(row["can_write"]),
                        site_scope=bool(row["site_scope"]), via="apikey")
    if p is None:
        return None
    if p.site_scope and not p.is_sysadmin:
        # A site-scope key is for sysadmins only; one held by anybody else reads as an ordinary key.
        p = _principal.Principal(**{**p.__dict__, "site_scope": False})
    limit = key_limit(tx, row["id"])
    if limit is not None:
        # A limited key is never more than what limits it, whatever its account has become.
        p = _principal.Principal(**{**p.__dict__, "limit": limit, "is_sysadmin": False, "write_exempt": False, "site_scope": False,
                                    "admin_teams": frozenset()})
    if grant is not None:
        p = _principal.Principal(**{**p.__dict__, "grant": grant})
    tx.run("UPDATE oap.api_keys SET last_used_at = now() WHERE id = :id "
           "AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')", id=row["id"])
    return p
