# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""What a new client server sets up for itself when the platform starts.

A client's server is provisioned with a settings file and its secrets, and nothing else: its database starts empty. Three
things would otherwise need a person at the server, and nobody can sign in to do them:

  * the first site administrator (OAP_FIRST_ADMIN_EMAIL): while the platform has no site administrator and has never had
    one made here, that account is made (or found) and becomes one, in the oldest team, or in a team named Home when
    there is none. Once only: a flag in site_config says it was done, so removing that administrator later never brings
    the rule back.
  * the Host's key (OAP_HOST_KEY): the same 64 hex characters the Host holds as its own key. The platform keeps only
    their HMAC, on a key of the Host's role, as make_host_key does. A new value revokes the key an earlier value made.
  * the sign-in provider (OAP_IDP_METADATA_URL): while the platform has no identity provider, that metadata source is
    added and fetched, and what it names is enabled, reading email, firstname and lastname. On an installation with a
    setup record, only the ONE provider the record names is turned on, and only when its signing certificate is the one
    the record's check confirmed (#103 R93 (3), record_provider).

While the write lock or read_only is on (#103 R115 (3) (iii)), the Host's key step does only two things: replace the
Host's own key, or make the first one on a new installation whose database has never had one (see host_key).

Each step runs under its own advisory lock, so the two workers starting together do it once, and each does nothing when
what it names is already there, so it runs on every start. A step that fails is logged and left for the next start: a
provider that cannot be fetched never stops the platform starting. Every change is in the audit log, as the system.
"""
import logging

from .audit import writer as audit
from .auth import apikeys, binding

log = logging.getLogger("oap.start")
SYSTEM = audit.Actor(kind="system")
FIRST_ADMIN_DONE = "oap_first_admin_made"
HOST_KEY_NAME = "Host (OAP_HOST_KEY)"
HOST_EMAIL = "host@oap-service.invalid"
ATTRS = {"email_attr": "email", "fname_attr": "firstname", "lname_attr": "lastname"}
_LOCK = 0x6F617073          # 'oaps': one advisory lock id per step below, offset by the step's number


def _locked(tx, step):
    tx.val("SELECT pg_advisory_xact_lock(:k)", k=_LOCK + step)


def _first_team(tx):
    return tx.val("SELECT t.id FROM oap.teams t WHERE NOT EXISTS (SELECT 1 FROM oap.team_archives a "
                  "WHERE a.team_id = t.id AND a.restored_at IS NULL) ORDER BY t.id LIMIT 1")


def first_admin(pool, email):
    """The account named becomes the first site administrator. Returns its id, or None when nothing was done."""
    email = (email or "").strip().lower()
    if "@" not in email:
        return None
    with pool.tx() as tx:
        _locked(tx, 1)
        if tx.val("SELECT 1 FROM oap.site_config WHERE name = :n", n=FIRST_ADMIN_DONE):
            return None
        if tx.val("SELECT 1 FROM oap.users WHERE is_sysadmin AND archived_at IS NULL AND deleted_at IS NULL"):
            return None
        uid = tx.val("SELECT id FROM oap.users WHERE lower(email) = :e", e=email)
        if uid is None:
            uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES (:e, '', '', true) RETURNING id",
                         e=email)
            audit.write(tx, SYSTEM, "user.create", target="email", new=email, detail={"userid": uid, "by": "start"})
        tx.run("UPDATE oap.users SET is_sysadmin = true, validated = true WHERE id = :u", u=uid)
        team = _first_team(tx)
        if team is None:
            team = tx.val("INSERT INTO oap.teams (name) VALUES ('Home') RETURNING id")
            audit.write(tx, SYSTEM, "team.create", team_id=team, target="team", new="Home", detail={"by": "start"})
            from .records import lookups
            lookups.add_new_team_statuses(tx, SYSTEM, team)        # #103 R125
        if tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin, is_owner) VALUES (:u, :t, true, true) "
                  "ON CONFLICT DO NOTHING", u=uid, t=team):
            audit.write(tx, SYSTEM, "membership.add", team_id=team, target="team", new=team, detail={"userid": uid})
        audit.write(tx, SYSTEM, "user.update", team_id=team, target="is_sysadmin", old="0", new="1",
                    detail={"userid": uid, "by": "start", "setting": "OAP_FIRST_ADMIN_EMAIL"})
        tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v)", n=FIRST_ADMIN_DONE, v=str(uid))
        return uid


def _limited(pool, cfg):
    """Whether the write lock or read_only is on (#103 R115 (3) (iii)): then R82's step is held to its limits. An
    installation whose state can't be read counts as locked."""
    from . import writelock
    from .people import site
    try:
        if writelock.is_locked(pool, cfg):
            return True
        with pool.tx(readonly=True) as tx:
            return site.read_only_on(tx)
    except Exception:  # noqa: BLE001 - an unknown state never means open
        return True


def _new_installation(tx, cfg):
    """A new installation (#103 R115 (3) (iii), R72): no credential has ever been ended, in the protected record or in
    the database (a manual restore marks them all, a replacement ends one), and its database has never had a key of the
    Host's role, revoked ones included. One started from a backup isn't new."""
    from . import writelock
    rec = writelock.read_record(getattr(cfg, "write_lock_record_file", ""))
    if rec is not None and rec["ended"]:
        return False
    if tx.val("SELECT 1 FROM oap.write_lock_credentials WHERE ended_at IS NOT NULL LIMIT 1"):
        return False
    return not tx.val("SELECT 1 FROM oap.key_limits WHERE role = 'host' LIMIT 1")


def host_key(pool, pepper, key, cfg):
    """A key of the Host's role whose HMAC is the one of OAP_HOST_KEY. Returns its id when one was made, else None.

    While the write lock or read_only is on (#103 R115 (3) (iii)) the step can do only two things: replace the Host's own
    key (one new key with the Host's role and nothing more, every earlier one of the name ended), or, on a NEW
    installation whose database has never had a Host key, make the first one. Its audit entry is saved in the same
    transaction, or no key is made or ended. An installation started from a backup gets no first key here."""
    key = (key or "").strip()
    if not apikeys.HOST_KEY_RE.match(key):
        if key:
            log.error("OAP_HOST_KEY is not 64 lowercase hex characters, so the Host's key was not registered")
        return None
    h = apikeys.digest(pepper, key)
    limited = _limited(pool, cfg)
    with pool.tx() as tx:
        _locked(tx, 2)
        if tx.val("SELECT 1 FROM oap.api_keys k JOIN oap.key_limits l ON l.api_key_id = k.id AND l.role = 'host' "
                  "WHERE k.hash = :h AND k.revoked_at IS NULL", h=h):
            return None
        if limited and not tx.val("SELECT 1 FROM oap.key_limits WHERE role = 'host' LIMIT 1") \
                and not _new_installation(tx, cfg):
            log.error("the Host's first key was not made: the write lock or read_only is on and this installation is not "
                      "new (it started from a backup, or its credentials were ended), so only a replacement of the "
                      "Host's own key is allowed")
            return None
        team = _first_team(tx)
        if team is None:
            log.warning("no team exists yet, so the Host's key waits for the next start")
            return None
        from .packages import record
        uid = record._service_account(tx, SYSTEM, HOST_EMAIL, "LabLynx OAP", "Host", team)
        for old in tx.all("SELECT k.id FROM oap.api_keys k JOIN oap.key_limits l ON l.api_key_id = k.id AND l.role = 'host' "
                          "WHERE k.name = :n AND k.revoked_at IS NULL", n=HOST_KEY_NAME):
            tx.run("UPDATE oap.api_keys SET revoked_at = now() WHERE id = :k", k=old["id"])
            audit.write(tx, SYSTEM, "apikey.revoke", target="api_key", old=HOST_KEY_NAME,
                        detail={"api_key_id": old["id"], "role": "host", "why": "OAP_HOST_KEY changed"})
        kid = tx.val("SELECT nextval(pg_get_serial_sequence('oap.api_keys', 'id'))")
        tx.run("INSERT INTO oap.api_keys (id, user_id, team_id, name, hash_scheme, hash, can_write, site_scope) "
               "VALUES (:id, :u, :t, :n, 'hmac-sha256', :h, true, false)", id=kid, u=uid, t=team, n=HOST_KEY_NAME, h=h)
        tx.run("INSERT INTO oap.key_limits (api_key_id, role) VALUES (:k, 'host')", k=kid)
        audit.write(tx, SYSTEM, "apikey.create", target="api_key", new=HOST_KEY_NAME,
                    detail={"api_key_id": kid, "role": "host", "by": "start", "setting": "OAP_HOST_KEY"})
        return kid


def sign_in_provider(pool, url, fetcher=None):
    """While no identity provider exists: add the source, fetch it, and enable the provider it names. Returns the
    providers enabled. Only a document naming exactly ONE identity provider is enabled: a federation aggregate (many
    providers) is added with every provider disabled and an error logged, so a sysadmin enables the one that is the
    site's own; otherwise any member of the federation could sign in as an account it asserts first (F-001)."""
    url = (url or "").strip()
    if not url.startswith("https://"):
        if url:
            log.error("OAP_IDP_METADATA_URL is not an https address, so no sign-in provider was set up")
        return []
    with pool.tx() as tx:
        _locked(tx, 3)
        if tx.val("SELECT 1 FROM oap.idps"):
            return []
        sid = tx.val("SELECT id FROM oap.idp_sources WHERE url = :u", u=url)
        if sid is None:
            sid = tx.val("INSERT INTO oap.idp_sources (url, auto_refresh) VALUES (:u, true) RETURNING id", u=url)
            audit.write(tx, SYSTEM, "config.update", target="idp_source", new=url,
                        detail={"source_id": sid, "op": "create", "by": "start", "setting": "OAP_IDP_METADATA_URL"})
    from .people import idp_refresh
    idp_refresh.refresh(pool, SYSTEM, sid, fetcher=fetcher)
    enabled = []
    with pool.tx() as tx:
        _locked(tx, 3)
        rows = tx.all("SELECT id, name, enabled FROM oap.idps WHERE source_id = :s ORDER BY id", s=sid)
        if len(rows) != 1:
            log.error("OAP_IDP_METADATA_URL names %d identity providers; none was enabled. A sysadmin enables the "
                      "site's own provider on the Sign-in providers screen", len(rows))
            return []
        for r in rows:
            tx.run("UPDATE oap.idps SET enabled = true, email_attr = :e, fname_attr = :f, lname_attr = :l, modified_at = now() "
                   "WHERE id = :i", i=r["id"], e=ATTRS["email_attr"], f=ATTRS["fname_attr"], l=ATTRS["lname_attr"])
            audit.write(tx, SYSTEM, "config.update", target="idp.enabled", old="0" if not r["enabled"] else "1", new="1",
                        detail={"idp_id": r["id"], "by": "start", **ATTRS})
            enabled.append(r["id"])
        binding.lock(tx)
        binding.settle(tx, SYSTEM)          # R94: the one provider enabled at first start is the one named
    return enabled


RECORD_PROVIDER_DONE = "oap_record_provider_on"


class _NotTurnedOn(Exception):
    pass


def _record_check(record):
    """The provider the setup record names and its check (#103 R93 (2), (3)), or (None, None, why)."""
    pr = record.get("provider") if isinstance(record, dict) else None
    eid = str((pr or {}).get("entityid") or "").strip() if isinstance(pr, dict) else ""
    check = (pr or {}).get("check") if isinstance(pr, dict) else None
    if not eid or not isinstance(check, dict):
        return None, None, "the setup record names no provider with its check"
    fp = str(check.get("fingerprint") or "").strip().lower().replace(":", "")
    if len(fp) != 64 or any(ch not in "0123456789abcdef" for ch in fp):
        return None, None, "the setup record's provider check holds no SHA-256 certificate fingerprint"
    return eid, dict(check, fingerprint=fp), None


def record_provider(pool, cfg, record, fetcher=None):
    """#103 R93 (2), (3) (work list D.4608): on an installation with a setup record, the ONE provider the record names is
    turned on at start, and only when every signing certificate its metadata (OAP_IDP_METADATA_URL) gives that provider
    is the certificate the record's check confirmed: provider.check.fingerprint, the SHA-256 of the certificate's DER
    (idp_refresh.fingerprint, D.4601). No multi-factor values are required (#103 R95 v41, D.4712). It is named for first sign-ins
    (R94), so the first administrator R81 made (first_admin) can sign in; the check is audited.

    Nothing else is turned on: no other provider the metadata names, nothing when the certificate is not the confirmed
    one, and nothing when the address, the metadata or the record's provider is missing. Each of those is logged with a
    plain reason that shows no value, and tried again at the next start. Once it has turned the provider on, a flag in
    site_config says so, so a later start never turns on a provider a site administrator has turned off. It changes no
    setting, makes no key and no account, and leaves the write lock as it is. Returns the provider's id when it was
    turned on, else None."""
    if record is None:
        return None
    eid, check, why = _record_check(record)
    if why:
        log.error("no sign-in provider was turned on at start: %s", why)
        return None
    with pool.tx(readonly=True) as tx:
        if tx.val("SELECT 1 FROM oap.site_config WHERE name = :n", n=RECORD_PROVIDER_DONE):
            return None
        if tx.val("SELECT 1 FROM oap.idps WHERE enabled LIMIT 1"):
            return None                       # a provider is already on: later changes go by R93 (3)'s routes
    url = (getattr(cfg, "idp_metadata_url", "") or "").strip()
    if not url.startswith("https://"):
        log.error("no sign-in provider was turned on at start: OAP_IDP_METADATA_URL is %s, so the setup record's provider "
                  "can't be read", "not an https address" if url else "not set")
        return None
    from .people import idp_refresh
    mismatch = ("no sign-in provider was turned on at start: the signing certificate the metadata gives the setup "
                "record's provider is not the one the record's check confirmed (#103 R93 (3))")

    def matches(certs):
        signing = [x for purpose, x in certs if purpose == 0]
        return bool(signing) and all(idp_refresh.fingerprint(x) == check["fingerprint"] for x in signing)

    # Read and check the metadata before anything is written: on a mismatch nothing at all is kept.
    try:
        found = [pv for pv in idp_refresh.parse((fetcher or idp_refresh.fetch)(url)) if pv["entityid"] == eid]
    except Exception as ex:               # noqa: BLE001 - a provider that can't be read never stops the start (R93 (6))
        log.error("no sign-in provider was turned on at start: the metadata at OAP_IDP_METADATA_URL couldn't be read "
                  "(%s); tried again at the next start", type(ex).__name__)
        return None
    if len(found) != 1:
        log.error("no sign-in provider was turned on at start: the metadata at OAP_IDP_METADATA_URL doesn't name the "
                  "provider the setup record names")
        return None
    pv = found[0]
    if not matches(pv["certs"]):
        log.error(mismatch)
        return None
    try:
        with pool.tx() as tx:
            _locked(tx, 3)
            binding.lock(tx)
            if tx.val("SELECT 1 FROM oap.site_config WHERE name = :n", n=RECORD_PROVIDER_DONE) or \
                    tx.val("SELECT 1 FROM oap.idps WHERE enabled LIMIT 1"):
                return None
            sid = tx.val("SELECT id FROM oap.idp_sources WHERE url = :u", u=url)
            if sid is None:
                sid = tx.val("INSERT INTO oap.idp_sources (url, auto_refresh) VALUES (:u, true) RETURNING id", u=url)
                audit.write(tx, SYSTEM, "config.update", target="idp_source", new=url,
                            detail={"source_id": sid, "op": "create", "by": "start", "setting": "OAP_IDP_METADATA_URL"})
            # Only the record's provider is applied; no other provider the metadata names is added (R93 (3)).
            idp_refresh.apply(tx, SYSTEM, sid, [pv], verified=False, checked_only=True)
            row = tx.one("SELECT id, enabled FROM oap.idps WHERE entityid = :e FOR UPDATE", e=eid)
            # Compared again with what will be used, in the transaction that turns it on: a provider row kept from before
            # (made by hand or by another source) keeps its own certificates, and those must be the confirmed one too.
            in_use = [(r["purpose"], r["x509"]) for r in
                      tx.all("SELECT purpose, x509 FROM oap.idp_certs WHERE idp_id = :i", i=row["id"])]
            if not matches(in_use):
                raise _NotTurnedOn(mismatch)          # rolls the whole transaction back: nothing is kept
            tx.run("UPDATE oap.idps SET enabled = true, email_attr = :e, fname_attr = :f, lname_attr = :l, modified_at = now() "
                   "WHERE id = :i", i=row["id"], e=ATTRS["email_attr"], f=ATTRS["fname_attr"], l=ATTRS["lname_attr"])
            audit.write(tx, SYSTEM, "idp.check", target="idp", new=str(check.get("way") or ""),
                        detail={"way": check.get("way"), "confirmed_by": check.get("confirmed_by"),
                                "confirmed_at": check.get("confirmed_at"), "fingerprint": check["fingerprint"],
                                "idp_id": row["id"], "entityid": eid, "by": "start", "from": "setup record"})
            audit.write(tx, SYSTEM, "config.update", target="idp.enabled", old="1" if row["enabled"] else "0", new="1",
                        detail={"idp_id": row["id"], "by": "start", "setting": "setup record", **ATTRS})
            binding.settle(tx, SYSTEM)          # R94: the one provider turned on is the one named for first sign-ins
            tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v)", n=RECORD_PROVIDER_DONE, v=str(row["id"]))
            log.info("the setup record's sign-in provider was turned on at start (its certificate is the one the record's "
                     "check confirmed)")
            return row["id"]
    except _NotTurnedOn as ex:
        log.error("%s", ex)
        return None


class NoAdministrator(Exception):
    """An installation in use has no active site administrator (#103 R92 (2)); the platform does not start."""


def administrator_check(pool, first_admin_email=""):
    """R92 (2): before any step changes anything, an installation in use must have an active site administrator. A first
    start (no one but the Host's own account yet) follows R81 and is let through. So is a start whose first_admin step
    will make one (#103 R93; a demo data copy has none, #137 R71 (4)): OAP_FIRST_ADMIN_EMAIL is a valid address and the
    first administrator has never been made here. Every other case is refused. Reads only."""
    from .people import lastadmin
    with pool.tx(readonly=True) as tx:
        used = tx.val("SELECT 1 FROM oap.users WHERE lower(email) <> :h AND deleted_at IS NULL LIMIT 1", h=HOST_EMAIL)
        if used and lastadmin.counts(tx)[0] < 1:
            email = (first_admin_email or "").strip().lower()
            if "@" in email and not tx.val("SELECT 1 FROM oap.site_config WHERE name = :n", n=FIRST_ADMIN_DONE):
                return
            raise NoAdministrator("This installation is in use and has no active site administrator, so it does not "
                                  "start and nothing was changed (#103 R92 (2)).")


class ChoiceNeeded(Exception):
    """Two or more identity providers are enabled and none is validly named for first sign-ins (#103 R94)."""


def first_provider_check(pool):
    """A restore or a later start (#103 R94): with one enabled provider, that one is named; with none, nothing is; with
    two or more and no valid choice, the platform does not start and nothing else is changed until a site
    administrator chooses (`oap sign-in-binding first-provider --idp N`, or the API). Returns the provider named."""
    with pool.tx() as tx:
        _locked(tx, 0)
        binding.lock(tx)
        try:
            binding.settle(tx, SYSTEM)
        except binding.BindingError as ex:
            raise ChoiceNeeded(str(ex)) from None
        return binding.first_provider(tx)


SHARING_DEFAULTS_DONE = "oap_sharing_defaults_made"
WIDE_SHARING_SETTINGS = ("allow_permission_organization", "allow_permission_full")      # 40 and 50


def sharing_defaults(pool):
    """#103 R36, C59: on a new release installation the two cross-team sharing levels, 'every connected user' (40) and
    'anyone with the link' (50), start OFF. A site administrator turns either on through the settings route, and that is
    recorded like every settings change. Once only: a flag in site_config says it was done, so turning one on later is
    never undone by a start. An installation that already holds records is not new, so its choices stand. Returns the
    settings turned off, or None when nothing was done."""
    with pool.tx() as tx:
        _locked(tx, 5)
        if tx.val("SELECT 1 FROM oap.site_config WHERE name = :n", n=SHARING_DEFAULTS_DONE):
            return None
        tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, '1')", n=SHARING_DEFAULTS_DONE)
        if tx.val("SELECT 1 FROM oap.records LIMIT 1"):
            return None
        turned_off = []
        for name in WIDE_SHARING_SETTINGS:
            if tx.val("SELECT 1 FROM oap.site_config WHERE name = :n", n=name):
                continue
            tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, '0')", n=name)
            audit.write(tx, SYSTEM, "config.update", target=name, old="1", new="0",
                        detail={"by": "start", "why": "cross-team sharing is off on a new installation (C59)"})
            turned_off.append(name)
        return turned_off or None


def handover_audit(pool, record):
    """#103 R93 (12): the approval of the first records' fingerprints, kept in the setup record, goes into the audit log once."""
    from .people import handover
    return handover.first_records_audit(pool, record)


def run(cfg, pool, pepper, fetcher=None):
    """Every step, each on its own. Returns what each did, for the log and the tests."""
    done = {}
    first_provider_check(pool)         # raises ChoiceNeeded before any step changes anything
    administrator_check(pool, cfg.first_admin_email)    # R92 (2): raises NoAdministrator before any step changes anything
    from .people import setup_record as SR
    try:
        release = SR.load(cfg) is not None
    except Exception:                         # noqa: BLE001 - a record that can't be read: never turn anything on
        release = True
    record = None
    try:
        record = SR.load(cfg)
    except Exception:                         # noqa: BLE001
        pass
    # #103 R93 (3): on an installation with a setup record, a provider that is not checked is never turned on
    # automatically; the one the record names and checks is (record_provider), and only when its certificate is the one
    # the check confirmed. Without a record (a demonstration or a test) the provider of OAP_IDP_METADATA_URL is.
    steps = (("first_admin", lambda: first_admin(pool, cfg.first_admin_email)),
             ("host_key", lambda: host_key(pool, pepper(), cfg.host_key, cfg)),
             ("first_records", lambda: bool(record) and handover_audit(pool, record)),
             ("sharing_defaults", lambda: release and sharing_defaults(pool)),
             ("sign_in_provider", lambda: [] if release else sign_in_provider(pool, cfg.idp_metadata_url, fetcher=fetcher)),
             ("record_provider", lambda: record_provider(pool, cfg, record, fetcher=fetcher)))
    for name, step in steps:
        try:
            done[name] = step()
        except Exception as ex:          # noqa: BLE001 - logged and left for the next start; the platform still starts
            done[name] = None
            log.error("start step %s failed, and is tried again at the next start: %s", name, type(ex).__name__)
    if any(done.values()):
        log.info("set up at start: %s", ", ".join(k for k, v in done.items() if v))
    return done
