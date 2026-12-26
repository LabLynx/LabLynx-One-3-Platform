# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Site configuration (read and change; secret values never answered) and identity-provider writes
(add, change and delete providers and their metadata sources).

Settings live in oap.site_config. A secret (an SMTP, LDAP, DSpace or timestamp-authority password,
the SAML private key, S3 keys) is sealed with AES-256-GCM under the key file named by
OAP_SECRET_KEY_FILE (32 random bytes, readable only by the service user) and is never answered:
GET /config gives '' and <name>_is_set (2.x answers stored secrets; LabLynx OAP never does). Names are the 2.x setting names (observed at the API,
GET /api/v2/config, 2026-10-28) plus LabLynx OAP's own; anything else answers 400 naming it, so a
mistyped setting is never stored silently. Settings that only applied to password sign-in are stored and have no effect (SSO only).
"""
import os
import re

from .. import errors, timefmt
from ..audit import writer as audit
from ..auth.apikeys import PEPPER_CHECK
from ..auth.binding import NAMES as BINDING_NAMES
from ..packages.sealed_records import LIST_SETTING as CHECKED_LIST
from . import lastadmin
from . import freelimits

# 2.x site settings by name (148, read from the answer of GET /api/v2/config on 2026-10-28).
ELAB_NAMES = frozenset((
    "a11y_statement", "a11y_statement_name", "admin_panel_custom_msg", "admin_validate", "admins_archive_users",
    "admins_create_users", "admins_create_users_remote_dir", "admins_import_users", "allow_permission_full",
    "allow_permission_organization", "allow_permission_team", "allow_permission_user", "allow_permission_useronly",
    "allow_users_change_identity", "announcement", "anon_users", "autologout_time", "blox_anon", "blox_enabled",
    "chat_url", "compounds_require_edit_rights", "cookie_validity_time", "dspace_host", "dspace_password",  # Compatibility API setting names
    "dspace_user", "email_domain", "email_send_grouped", "emit_audit_logs", "enforce_mfa", "extauth_email",
    "extauth_firstname", "extauth_lastname", "extauth_remote_user", "extauth_teams", "inventory_require_edit_rights",
    "keeex_enabled", "keeex_host", "keeex_port", "lang", "ldap_base_dn", "ldap_email", "ldap_firstname", "ldap_host",
    "ldap_lastname", "ldap_password", "ldap_port", "ldap_scheme", "ldap_search_attr", "ldap_sync_teams", "ldap_team",
    "ldap_team_create", "ldap_toggle", "ldap_use_tls", "ldap_username", "legal_notice", "legal_notice_name",
    "local_auth_enabled", "local_login", "local_login_hidden_only_sysadmin", "local_login_only_sysadmin",
    "local_register", "login_announcement", "login_tries", "logout_url", "mail_from", "max_password_age_days",
    "max_revisions", "min_days_revisions", "min_delta_revisions", "min_password_length", "onboarding_email_active",
    "onboarding_email_admins_body", "onboarding_email_admins_subject", "onboarding_email_body",
    "onboarding_email_different_for_admins", "onboarding_email_subject", "password_complexity_requirement",
    "privacy_policy", "privacy_policy_name", "proxy", "remember_me_allowed", "remember_me_checked",
    "remote_dir_config", "remote_dir_service", "s3_bucket_name", "s3_endpoint", "s3_exports_bucket_name",
    "s3_exports_endpoint", "s3_exports_path_prefix", "s3_exports_region", "s3_exports_toggle",
    "s3_exports_use_dedicated_bucket", "s3_exports_use_path_style_endpoint", "s3_exports_verify_cert",
    "s3_path_prefix", "s3_region", "s3_use_path_style_endpoint", "s3_verify_cert", "saml_allowrepeatattributename",
    "saml_authnrequestssigned", "saml_baseurl", "saml_debug", "saml_entityid", "saml_fallback_orgid",
    "saml_logoutrequestsigned", "saml_logoutresponsesigned", "saml_lowercaseurlencoding", "saml_nameidencrypted",
    "saml_nameidformat", "saml_privatekey", "saml_relaxdestinationvalidation", "saml_signmetadata", "saml_strict",
    "saml_sync_email_idp", "saml_sync_teams", "saml_team_create", "saml_team_default", "saml_toggle",
    "saml_user_default", "saml_wantassertionsencrypted", "saml_wantassertionssigned", "saml_wantmessagessigned",
    "saml_wantnameid", "saml_wantnameidencrypted", "saml_wantxmlvalidation", "saml_x509", "saml_x509_new", "schema",
    "smtp_address", "smtp_encryption", "smtp_password", "smtp_port", "smtp_username", "smtp_verify_cert",
    "support_url", "terms_of_service", "terms_of_service_name", "ts_authority", "ts_balance", "ts_cert", "ts_hash",
    "ts_limit", "ts_login", "ts_password", "ts_url", "uploads_storage", "user_msg_need_local_account_created",
    "users_validity_is_externally_managed"))
# LabLynx OAP's own settings: read-only mode and its note, whether a team's records may be purged, the S3 file
# store's credentials, and the most days an API key a person makes may last (0: no end; people/me.py). Calculated Fields'
# master switch and the teams it is off for (#9 R2, R53: on everywhere unless a sysadmin turns it off; records/calculated.py).
# Free sign-up (#152 R13): the switch (off, test or on; off is the shipped state) and the marked test list of addresses
# that may sign up while it is at test (auth/signup.py), and the app ids a new Free team may use (free_signup_apps,
# empty as shipped: the site names the product it offers free). Each change is a config.update audit row naming who made it.
# Guard rails (#152 R7, R8, R9, R18; people/freelimits.py): the sign-up rate limits per network address and per email
# domain (per hour and per day; 0: no limit; the domain limits are 0 as shipped, T6b), the storage a new Free team
# starts with (free_storage_mb, 1024 = 1 GB) and its AI (free_ai, off). Each team's own copy (team_storage_mb_<id>, team_ai_<id>) is changed by its own name.
# Invitations (#152 R4): the days an invitation link lasts (invite_expiry_days, default 14, people/invitations.py).
# Contact sales (#152 R10, R20): where the site's /contact-sales address goes (contact_sales_url, an https address or an email address, kept as mailto:;
# api/sitelinks.py; empty as shipped, so no address is written in the code: the site sets its own). Each change is a
# config.update audit row.
OAP_NAMES = frozenset(("read_only", "allow_purge", "write_policy_note", "s3_access_key", "s3_secret_key",
                       "upload_max_size", "mail_subject_prefix", "api_key_max_days", "calculated_fields",
                       "calculated_fields_off_teams", "draft_retention_days", "ts_require_trusted", "correction_approvers",
                       "team_isolation", "free_signup", "free_signup_test_addresses", "free_signup_apps", "invite_expiry_days",
                       "contact_sales_url", "mail_reply_to") + freelimits.NAMES)
FREE_SIGNUP_POSITIONS = ("off", "test", "on")
WHOLE_NUMBERS = frozenset(("api_key_max_days", "draft_retention_days", "invite_expiry_days"))
NAMES = ELAB_NAMES | OAP_NAMES
SECRETS = frozenset(("smtp_password", "ldap_password", "dspace_password", "ts_password", "saml_privatekey",
                     "s3_access_key", "s3_secret_key"))
# Not settable through the API: the schema version is LabLynx OAP's own (only migrations change it).
READ_ONLY_NAMES = frozenset(("schema",))
DEFAULTS = {**freelimits.DEFAULTS, "invite_expiry_days": "14", "mail_reply_to": "", "contact_sales_url": "", "free_signup": "off", "free_signup_test_addresses": "", "free_signup_apps": "", "team_isolation": "1", "correction_approvers": "sysadmin", "ts_require_trusted": "0", "draft_retention_days": "0", "calculated_fields": "1", "calculated_fields_off_teams": "", "read_only": "0", "autologout_time": "15", "cookie_validity_time": "720", "allow_purge": "0", "api_key_max_days": "365", "min_delta_revisions": "100", "max_revisions": "10",
            "min_days_revisions": "23", "upload_max_size": str(100 * 1024 * 1024),
            "inventory_require_edit_rights": "0", "compounds_require_edit_rights": "0", "ts_hash": "sha256",  # Compatibility API setting names
            "smtp_port": "25", "min_password_length": "12", "admins_create_users_remote_dir": "0",
            "saml_debug": "0", "uploads_storage": "1", "admin_panel_custom_msg": "",
            "allow_users_change_identity": "0", "allow_permission_full": "1", "allow_permission_organization": "1",
            "allow_permission_team": "1", "allow_permission_user": "1", "allow_permission_useronly": "1"}
MAX_VALUE = 100000
# Dropped features whose 2.x settings are stored and answered for the Compatibility API only, exactly as 2.x reads and
# writes them, and that nothing on the Platform acts on (inert). The remote directory lookup (look a person up in an
# outside directory when creating them): dropped by decision, 2026-11-10; the Platform's own
# admin screens do not offer it.
INERT = frozenset(("admins_create_users_remote_dir", "remote_dir_service", "remote_dir_config"))


# Which team made each storage unit (D.5714), kept as data because a storage unit has no team of its own: written when a
# unit is made, read to keep a site that keeps teams apart from showing one team's locations to another. Not a setting.
UNIT_TEAMS = "storage_unit_teams"


class SealKeyMissing(Exception):
    pass


class SealKeyWrong(Exception):
    """A sealed setting does not open under the key in place: it was sealed under another key (the key was replaced,
    or the setting came from another installation). Carries the setting's name, never its value."""

    def __init__(self, name):
        super().__init__(name)
        self.name = name


# What an administrator is told when a sealed setting does not open.
WRONG_KEY_WORDS = ("it was sealed under a different secret-sealing key from the one this server has now. Enter it again "
                   "in the site settings, or put the original key back")


def _sysadmin(p):
    if not p.is_sysadmin:
        raise errors.forbidden("Only a sysadmin can do that.")


def _writer(p):
    if not p.can_write:
        raise errors.forbidden("This API key is read-only.")


# ------------------------------------------------------------------------------------ sealing
def make_secret_key(path):
    """Create the 32-byte sealing key (mode 0600) if it is missing."""
    if os.path.exists(path):
        return False
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(os.urandom(32))
    return True


def _key(cfg):
    try:
        with open(cfg.secret_key_file, "rb") as fh:
            k = fh.read()
    except OSError:
        raise SealKeyMissing()
    if len(k) != 32:
        raise SealKeyMissing()
    return k


def seal(cfg, name, text):
    """nonce (12 bytes) || AES-256-GCM(text), the setting's name bound in as associated data."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = os.urandom(12)
    return nonce + AESGCM(_key(cfg)).encrypt(nonce, text.encode("utf-8"), name.encode("utf-8"))


def unseal(cfg, name, blob):
    """The clear value. SealKeyMissing when the key file is missing; SealKeyWrong when the value does not open under
    the key in place (the authentication tag does not match: another key, or a value sealed under another name)."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    blob = bytes(blob)
    try:
        return AESGCM(_key(cfg)).decrypt(blob[:12], blob[12:], name.encode("utf-8")).decode("utf-8")
    except InvalidTag:
        raise SealKeyWrong(name) from None


def unseals(cfg, name, blob):
    """True when a stored secret opens under the key in place, False when it does not or the key is missing."""
    try:
        unseal(cfg, name, blob)
        return True
    except (SealKeyMissing, SealKeyWrong):
        return False


def sealing_check(tx, cfg):
    """The readiness line for the secret-sealing key: 'ok' when every stored secret setting opens under the
    key in place (or none is stored), else which ones do not and why. Names settings, never values."""
    rows = tx.all("SELECT name, value_enc FROM oap.site_config WHERE is_secret AND value_enc IS NOT NULL ORDER BY name")
    try:
        _key(cfg)
    except SealKeyMissing:
        return ("missing: the key file is missing" + (", so %s cannot be read" % ", ".join(r["name"] for r in rows)
                                                       if rows else "") + " (oap init-secret-key)")
    bad = [r["name"] for r in rows if not unseals(cfg, r["name"], r["value_enc"])]
    if bad:
        return "replaced: %s cannot be unsealed; %s" % (", ".join(bad), WRONG_KEY_WORDS)
    return "ok"


def secret(tx, cfg, name):
    """A secret setting's clear value for LabLynx OAP's own use (mail, timestamps), or None."""
    row = tx.one("SELECT value_enc FROM oap.site_config WHERE name = :n AND is_secret", n=name)
    if row is None or row["value_enc"] is None:
        return None
    return unseal(cfg, name, row["value_enc"])


def value(tx, name, default=None):
    v = tx.val("SELECT value FROM oap.site_config WHERE name = :n AND NOT is_secret", n=name)
    if v is None:
        v = DEFAULTS.get(name, default)
    return v


def flag(tx, name):
    return str(value(tx, name, "0") or "0").strip().lower() in ("1", "true", "yes", "on")


# ---------------------------------------------------------------------------- read and change
def read_config(tx, p, cfg=None):
    """The site settings. A secret answers only <name>_is_set; with the process settings (cfg) a stored one also
    answers <name>_unseals, false when it does not open under the key in place."""
    _sysadmin(p)
    stored = {r["name"]: r for r in tx.all("SELECT name, value, is_secret, value_enc FROM oap.site_config")}
    out = {}
    for name in sorted(NAMES | set(stored)):
        if name in BINDING_NAMES or name == PEPPER_CHECK or name.startswith(("team_invite_", "labportal_staff_pending_")):
            continue      # sign-in binding's own state: changed only through its own acts, never as a site setting
        if name == CHECKED_LIST or name == UNIT_TEAMS:
            continue      # the Host's checked list of the sealed records (#111 R67 (1) (c)): only the Host's report changes it
        r = stored.get(name)
        if name in SECRETS or (r is not None and r["is_secret"]):
            out[name] = ""
            out[name + "_is_set"] = bool(r is not None and r["value_enc"] is not None)
            if cfg is not None and out[name + "_is_set"]:
                out[name + "_unseals"] = unseals(cfg, name, r["value_enc"])
        else:
            out[name] = r["value"] if r is not None else DEFAULTS.get(name)
    return out


def _text(name, v):
    if v is None:
        return None
    if isinstance(v, bool):
        return "1" if v else "0"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, str):
        if len(v) > MAX_VALUE:
            raise errors.bad("Incorrect value for %s: too long" % name)
        return v
    raise errors.bad("Incorrect value for %s" % name)


CORRECTION_APPROVERS = ("sysadmin", "team_admin")


def _check_correction_approvers(values):
    """#103 R104 (4): who approves a correction of a wrong-patient record, and so who may open the wrong copy afterwards:
    sysadmin (site administrators only, the starting value) or team_admin (also the administrators of the record's team)."""
    if "correction_approvers" in values:
        v = str(values["correction_approvers"] if values["correction_approvers"] is not None else "sysadmin").strip().lower()
        if v not in CORRECTION_APPROVERS:
            raise errors.bad("Incorrect value for correction_approvers: sysadmin or team_admin")
        values["correction_approvers"] = v


def _check_calculated_fields(tx, values):
    """#9 R2: calculated_fields is 1 (on) or 0 (off); calculated_fields_off_teams lists the ids of existing teams it is
    off for, separated by commas, and is written back in order with no repeats. Anything else is refused."""
    if "calculated_fields" in values:
        v = str(values["calculated_fields"] if values["calculated_fields"] is not None else "1").strip().lower()
        if v not in ("0", "1", "true", "false", "on", "off", "yes", "no"):
            raise errors.bad("Incorrect value for calculated_fields: 1 (on) or 0 (off)")
        values["calculated_fields"] = "1" if v in ("1", "true", "on", "yes") else "0"
    if "calculated_fields_off_teams" in values:
        text = str(values["calculated_fields_off_teams"] or "").strip()
        parts = [x.strip() for x in text.split(",") if x.strip()] if text else []
        if any(not x.isdecimal() or len(x) > 9 for x in parts):
            raise errors.bad("Incorrect value for calculated_fields_off_teams: team ids separated by commas")
        ids = sorted({int(x) for x in parts})
        if ids:
            known = {r["id"] for r in tx.all("SELECT id FROM oap.teams WHERE id = ANY(:ids)", ids=ids)}
            unknown = [str(i) for i in ids if i not in known]
            if unknown:
                raise errors.bad("Incorrect value for calculated_fields_off_teams: no team %s" % ", ".join(unknown))
        values["calculated_fields_off_teams"] = ",".join(str(i) for i in ids)


SESSION_LIMITS = ("autologout_time", "cookie_validity_time")


def _check_session_limits(tx, values):
    """#103 R42: the idle limit (autologout_time) and the total limit (cookie_validity_time) are whole numbers of minutes,
    the idle limit at least 5 and the total at least 30, and the idle limit no more than the total. There is no maximum.
    An empty value goes back to the starting setting (15 and 720). Anything else is refused and nothing changes."""
    from ..auth import sessions as _s
    if not set(SESSION_LIMITS) & set(values):
        return
    names = {"autologout_time": "the idle limit", "cookie_validity_time": "the total limit"}
    floors = {"autologout_time": _s.MIN_IDLE_MINUTES, "cookie_validity_time": _s.MIN_TOTAL_MINUTES}
    starting = {"autologout_time": _s.IDLE_MINUTES, "cookie_validity_time": _s.ABSOLUTE_MINUTES}
    after = {}
    for k in SESSION_LIMITS:
        if k in values:
            v = values[k]
        else:
            v = tx.val("SELECT value FROM oap.site_config WHERE name = :n", n=k)
        text = str(v).strip() if v is not None else ""
        if text == "":
            after[k] = starting[k]
            if k in values:
                values[k] = None
            continue
        if not text.isdecimal():
            raise errors.bad("Incorrect value for %s: give %s as a whole number of minutes" % (k, names[k]))
        n = int(text)
        if k in values and n < floors[k]:
            raise errors.bad("Incorrect value for %s: %s must be at least %d minutes" % (k, names[k], floors[k]))
        after[k] = max(n, floors[k])
        if k in values:
            values[k] = str(n)
    if after["autologout_time"] > after["cookie_validity_time"]:
        raise errors.bad("Incorrect value for autologout_time: the idle limit (%d minutes) cannot be longer than the "
                         "total limit (%d minutes)" % (after["autologout_time"], after["cookie_validity_time"]))


CONFIRM = "confirm_open_sessions"


def _confirm_session_limits(tx, values, confirmed):
    """#103 R42: a change of a session limit is confirmed in a second step that says how many open sessions it will
    affect. The first request changes nothing and answers 409 with that number (in the message and the
    X-OAP-Open-Sessions header); the same request sent again with confirm_open_sessions set to that number applies it.
    If the number has moved meanwhile, the answer is 409 again with the new number."""
    changing = [k for k in SESSION_LIMITS if k in values and str(values[k] or "") != str(value(tx, k) or "")]
    if not changing:
        return
    from ..auth import sessions
    _idle, life = sessions.limits(tx)
    n = int(tx.val("SELECT count(*) FROM oap.sessions WHERE revoked_at IS NULL AND expires_at > now() "
                   "AND created_at > now() - make_interval(mins => :life)", life=life) or 0)
    try:
        ok = confirmed is not None and int(str(confirmed)) == n
    except ValueError:
        ok = False
    if not ok:
        raise errors.OAPError(409, "Confirm the change: it applies to %d open session(s) at their next request." % n,
                              "Send the same request again with confirm_open_sessions: %d." % n,
                              headers={"X-OAP-Open-Sessions": str(n)})


# #103 R98: THE REQUIRED PROTECTIONS. On a release installation (one with a setup record) each of these site settings
# has one value, the same on every installation, and nothing turns it off: not a settings route, not a written
# exception. A change to one of them is refused and audited (config.refused). There is no separate health-information
# mode. A setting the specification lets a client choose, such as the two session limits of R42, is not in this list.
REQUIRED_PROTECTIONS = {
    "saml_strict": "1",                             # the sign-in response is checked strictly
    "saml_wantassertionssigned": "1",               # an unsigned assertion is refused
    "saml_wantmessagessigned": "1",                 # an unsigned message is refused
    "saml_wantxmlvalidation": "1",                  # the response is validated against the schema
    "saml_relaxdestinationvalidation": "0",         # the destination of a response is always checked
    "saml_authnrequestssigned": "1",                # our sign-in requests are signed
}


class RequiredProtection(errors.OAPError):
    """A change to a required protection (R98). Carries the setting names, for the audit entry."""

    def __init__(self, names):
        super().__init__(403, "This setting is a required protection and cannot be changed on this installation: %s."
                         % ", ".join(names), "Required protections are the same on every installation (R98).")
        self.names = names


def protective_state(cfg):
    """What protects a release installation, in one comparable value (R98: the same on every new installation, hosted or
    on a customer's server). Raises when the installation is not a release installation, or its process settings break a
    rule: it holds no choice of its own."""
    from .. import settings as S
    if not S.is_release(cfg):
        raise ValueError("not a release installation")
    S._release_rules(cfg)
    cfg.db_params()
    return {"site": dict(sorted(REQUIRED_PROTECTIONS.items())),
            "act_writes_on_live_session": False, "request_limits_on": True, "database": "verify-full"}


def is_release(cfg):
    from ..settings import is_release as _r
    return _r(cfg)


def _check_required(cfg, values):
    if not is_release(cfg):
        return
    bad = sorted(k for k, want in REQUIRED_PROTECTIONS.items() if k in values and values[k] != want)
    if bad:
        raise RequiredProtection(bad)


LOCKED_SETTINGS = frozenset(("inventory_require_edit_rights", "compounds_require_edit_rights"))
_ADDRESS = re.compile(r"^[^@\s,]+@[^@\s,]+\.[^@\s,]+$")


def _free_position(v):
    """The free sign-up switch: off, test or on. "test only" is taken as test; anything else is refused, never stored."""
    w = " ".join(str(v if v is not None else "off").strip().lower().split())
    w = {"test only": "test"}.get(w, w)
    if w not in FREE_SIGNUP_POSITIONS:
        raise errors.bad("Incorrect value for free_signup: give off, test or on")
    return w


def _test_addresses(v):
    """The marked test list: email addresses, one per line (commas or spaces also separate), lower case, each once."""
    out = []
    for a in str(v or "").replace(",", " ").split():
        a = a.strip().lower()
        if not _ADDRESS.match(a):
            raise errors.bad("Incorrect value for free_signup_test_addresses: %s is not an email address" % a[:200])
        if a not in out:
            out.append(a)
    return "\n".join(out)


_APP_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def _free_apps(v):
    """The apps a new Free team may use: app ids (lower case letters, digits, dot, dash, underscore), separated by commas
    or spaces, written back with commas, each once. Empty clears the list (a Free sign-up is then refused as closed)."""
    out = []
    for a in str(v or "").replace(",", " ").split():
        a = a.strip().lower()
        if not _APP_ID.match(a):
            raise errors.bad("Incorrect value for free_signup_apps: %s is not an app id" % a[:64])
        if a not in out:
            out.append(a)
    return ",".join(out) or None


_EMAIL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
                    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+")


def _reply_to(v):
    """The Reply-To address on the site's outgoing mail (mail_reply_to; D.5781): one email address, or empty for none."""
    w = str(v if v is not None else "").strip()
    if not w:
        return None
    if len(w) > 254 or any(ch.isspace() or ord(ch) < 32 for ch in w) or not _EMAIL.fullmatch(w):
        raise errors.bad("Incorrect value for mail_reply_to: give one email address, or leave it empty")
    return w


def _contact_sales(v):
    """An https address with a host and no spaces, or an email address (kept as mailto:name@domain, with no ?subject
    or other fields, so nothing can be added to the message); empty clears it."""
    from urllib.parse import urlparse
    w = str(v if v is not None else "").strip()
    if not w:
        return None
    if any(ch.isspace() or ord(ch) < 32 for ch in w) or len(w) > 2048:
        raise errors.bad("Incorrect value for contact_sales_url: give an https:// address or an email address")
    mail = w[7:] if w.lower().startswith("mailto:") else w
    if "@" in mail and "/" not in mail and len(mail) <= 254 and _EMAIL.fullmatch(mail):
        return "mailto:" + mail
    u = urlparse(w)
    if u.scheme == "https" and u.hostname and not u.username and not u.password:
        return w
    raise errors.bad("Incorrect value for contact_sales_url: give an https:// address or an email address")


def patch_config(tx, p, actor, cfg, body):
    _sysadmin(p)
    _writer(p)
    if not isinstance(body, dict) or not body:
        raise errors.bad("Send the settings to change as {name: value}")
    body = dict(body)
    confirmed = body.pop(CONFIRM, None)
    unknown = sorted(k for k in body if k not in NAMES and not freelimits.is_per_team(k))
    if unknown:
        raise errors.bad("Unknown setting: %s" % ", ".join(unknown[:20]))
    fixed = sorted(k for k in body if k in READ_ONLY_NAMES)
    if fixed:
        raise errors.bad("This setting cannot be changed: %s" % ", ".join(fixed))
    if LOCKED_SETTINGS & set(body):                # #103 R119: locked; read-only refuses them for everyone
        from . import site as site_mod
        if site_mod.read_only_on(tx):
            raise errors.forbidden(errors.READ_ONLY_MESSAGE)
    values = {k: _text(k, v) for k, v in body.items()}          # validate everything first
    for k in WHOLE_NUMBERS & set(values):
        if values[k] is not None and not str(values[k]).strip().isdecimal():
            raise errors.bad("Incorrect value for %s: give a whole number of days, 0 or more" % k)
    _check_required(cfg, values)
    _check_calculated_fields(tx, values)
    _check_correction_approvers(values)
    _check_session_limits(tx, values)
    _confirm_session_limits(tx, values, confirmed)
    if values.get("invite_expiry_days") is not None and int(values["invite_expiry_days"]) < 1:
        raise errors.bad("Incorrect value for invite_expiry_days: give a whole number of days, 1 or more")
    for k in [k for k in values if k in freelimits.NAMES or freelimits.is_per_team(k)]:
        values[k] = freelimits.check_value(k, values[k])
        if freelimits.is_per_team(k) and tx.val("SELECT 1 FROM oap.teams WHERE id = :t", t=int(k.rsplit("_", 1)[1])) is None:
            raise errors.bad("Unknown setting: %s names no team" % k)
    if "free_signup" in values:
        values["free_signup"] = _free_position(values["free_signup"])
    if "free_signup_test_addresses" in values:
        values["free_signup_test_addresses"] = _test_addresses(values["free_signup_test_addresses"])
    if "free_signup_apps" in values:
        values["free_signup_apps"] = _free_apps(values["free_signup_apps"])
    if "contact_sales_url" in values:
        values["contact_sales_url"] = _contact_sales(values["contact_sales_url"])
    if "mail_reply_to" in values:
        values["mail_reply_to"] = _reply_to(values["mail_reply_to"])
    sealed = {}
    for k, v in values.items():
        if k in SECRETS and v not in (None, ""):
            try:
                sealed[k] = seal(cfg, k, v)
            except SealKeyMissing:
                raise errors.OAPError(503, "Secret settings cannot be stored: the server's sealing key is missing.")
    for k, v in values.items():
        if k in SECRETS:
            old_set = tx.val("SELECT value_enc IS NOT NULL FROM oap.site_config WHERE name = :n", n=k)
            if v in (None, ""):
                tx.run("INSERT INTO oap.site_config (name, value, is_secret, value_enc, updated_by) "
                       "VALUES (:n, NULL, true, NULL, :u) ON CONFLICT (name) DO UPDATE SET value = NULL, "
                       "is_secret = true, value_enc = NULL, updated_at = now(), updated_by = EXCLUDED.updated_by",
                       n=k, u=p.user_id)
                if old_set:
                    audit.write(tx, actor, "config.update", target=k, detail={"secret": "cleared"})
            else:
                tx.run("INSERT INTO oap.site_config (name, value, is_secret, value_enc, updated_by) "
                       "VALUES (:n, NULL, true, :e, :u) ON CONFLICT (name) DO UPDATE SET value = NULL, "
                       "is_secret = true, value_enc = EXCLUDED.value_enc, updated_at = now(), "
                       "updated_by = EXCLUDED.updated_by", n=k, e=sealed[k], u=p.user_id)
                audit.write(tx, actor, "config.update", target=k, detail={"secret": "set"})   # never the value
            continue
        old = tx.one("SELECT value FROM oap.site_config WHERE name = :n", n=k)
        if old is not None and old["value"] == v:
            continue
        tx.run("INSERT INTO oap.site_config (name, value, updated_by) VALUES (:n, :v, :u) ON CONFLICT (name) "
               "DO UPDATE SET value = EXCLUDED.value, is_secret = false, value_enc = NULL, updated_at = now(), "
               "updated_by = EXCLUDED.updated_by", n=k, v=v, u=p.user_id)
        audit.write(tx, actor, "config.update", target=k, old=old["value"] if old else DEFAULTS.get(k), new=v)
    return read_config(tx, p, cfg)


# ------------------------------------------------------------------------- identity providers
_IDP_TEXT = ("name", "entityid", "email_attr", "team_attr", "fname_attr", "lname_attr", "orgid_attr", "orcid_attr")
IDP_COLUMNS = frozenset(_IDP_TEXT + ("enabled",))
_CERT_PEM = re.compile(r"^[A-Za-z0-9+/=\s-]+$")


def _idp_values(body, creating):
    vals = {}
    for k, v in body.items():
        if k in ("id", "certs", "endpoints", "source", "created_at", "modified_at", "first_sign_in", "first_sign_in_to", "check"):
            continue
        if k not in IDP_COLUMNS:
            raise errors.bad("Unknown identity provider field: %s" % k)
        if k == "enabled":
            vals[k] = str(v).strip().lower() in ("1", "true", "on", "yes")
        else:
            t = "" if v is None else str(v).strip()
            if k in ("name", "entityid", "email_attr") and not t:
                raise errors.bad("Incorrect value for %s: it is empty" % k)
            vals[k] = t
    if creating:
        for k in ("name", "entityid"):
            if not vals.get(k):
                raise errors.bad("Incorrect value for %s: it is required" % k)
    return vals


def _certs(body):
    out = []
    for c in body.get("certs") or []:
        if isinstance(c, str):
            c = {"x509": c, "purpose": 0}
        x = str((c or {}).get("x509") or "").strip()
        if not x or not _CERT_PEM.match(x):
            raise errors.bad("Incorrect value for certs: an x509 certificate in PEM or base64")
        purpose = int((c or {}).get("purpose") or 0)
        if purpose not in (0, 1):
            raise errors.bad("Incorrect value for certs: purpose 0 (signing) or 1 (encryption)")
        out.append((purpose, x))
    return out


def _endpoints(body):
    out = []
    for e in body.get("endpoints") or []:
        loc = str((e or {}).get("location") or "").strip()
        if not loc.startswith("https://"):
            raise errors.bad("Incorrect value for endpoints: location must be an https address")
        binding = (e or {}).get("binding", 0)
        # 1 HTTP-Redirect, 0 HTTP-POST: the codes 2.x stores (auth/saml.py CODE_REDIRECT, CODE_POST)
        binding = {"HTTP-Redirect": 1, "HTTP-POST": 0}.get(binding, binding)
        if binding not in (0, 1):
            raise errors.bad("Incorrect value for endpoints: binding HTTP-Redirect or HTTP-POST")
        out.append((bool((e or {}).get("is_slo")), binding, loc))
    return out


def _put_children(tx, idp_id, certs, endpoints, body):
    import hashlib
    if "certs" in body:
        tx.run("DELETE FROM oap.idp_certs WHERE idp_id = :i", i=idp_id)
        for purpose, x in certs:
            tx.run("INSERT INTO oap.idp_certs (idp_id, purpose, x509, sha256) VALUES (:i, :p, :x, :h) "
                   "ON CONFLICT DO NOTHING", i=idp_id, p=purpose, x=x,
                   h=hashlib.sha256("".join(x.split()).encode()).hexdigest())
    if "endpoints" in body:
        tx.run("DELETE FROM oap.idp_endpoints WHERE idp_id = :i", i=idp_id)
        for is_slo, binding, loc in endpoints:
            tx.run("INSERT INTO oap.idp_endpoints (idp_id, is_slo, binding, location) VALUES (:i, :s, :b, :l)",
                   i=idp_id, s=is_slo, b=binding, l=loc)


def _first_sign_in(body):
    """first_sign_in in a provider body: True names this provider for first sign-ins, False clears it if it is the one
    named, None (absent) leaves it. The act is sign-in binding's own (binding.set_first_provider), audited as
    the command `oap sign-in-binding first-provider` is."""
    if "first_sign_in" not in body:
        return None
    v = body["first_sign_in"]
    if isinstance(v, bool):
        return v
    t = str(v).strip().lower()
    if t in ("1", "true", "on", "yes"):
        return True
    if t in ("0", "false", "off", "no", ""):
        return False
    raise errors.bad("Incorrect value for first_sign_in: 1 or 0")


def _first_sign_in_to(body):
    """first_sign_in_to in a body: the id of ANOTHER enabled provider to name for first sign-ins in this same request
    (#103 R94), so the named provider can be turned off or removed. None when absent."""
    v = (body or {}).get("first_sign_in_to")
    if v is None:
        return None
    if isinstance(v, bool) or not str(v).strip().isdigit():
        raise errors.bad("Incorrect value for first_sign_in_to: the id of an enabled identity provider")
    return int(v)


def _apply_first_sign_in(tx, p, actor, idp_id, want, to=None, removed=False, before=None):
    """The one provider named for first sign-ins (#103 R94): this request names idp_id (want), or names another (to),
    and then the rule is checked in the same transaction. Naming 0 on the named one is refused while a provider is
    enabled (name another one instead). A change that would leave two or more enabled with none named is refused."""
    from ..auth import binding
    names = idp_id if want else to
    try:
        if want is False and not removed and names is None and binding.first_provider(tx) == idp_id \
                and binding.enabled_ids(tx):
            raise binding.BindingError("This is the provider named for first sign-ins: name another enabled provider "
                                       "instead (first_sign_in 1 on it).")
        if names is None and before is not None and binding.enabled_ids(tx) == before:
            return              # the request touched neither which providers are enabled nor the named one
        binding.settle(tx, actor, names)
    except binding.BindingError as e:
        raise errors.bad(str(e))


def _checked(tx, p, actor, record, body, entityid, certs_in_use, idp_id=None):
    """R93 (3): on an installation with a setup record, the request carries a good check of these exact values; audited."""
    from . import setup_record as SR
    email = tx.val("SELECT email FROM oap.users WHERE id = :u", u=p.user_id) if p.user_id else ""
    # The values listed now, read in this same transaction: the setup record and its newest checked entries (R95 (6)).
    check = SR.require_check(SR.with_entries(tx, record), p, body, entityid, certs_in_use, changer_email=email)
    audit.write(tx, actor, "idp.check", target="idp", new=check["way"],
                detail=dict(check, idp_id=idp_id, entityid=entityid))
    return check


def create_idp(tx, p, actor, body, record=None):
    _sysadmin(p)
    _writer(p)
    lastadmin.record_check(tx, actor)       # R92 (2): at least two active, one with no end date
    body = body or {}
    vals = _idp_values(body, True)
    first, to = _first_sign_in(body), _first_sign_in_to(body)
    certs, endpoints = _certs(body), _endpoints(body)
    from ..auth import binding
    binding.lock(tx)
    before = binding.enabled_ids(tx)
    if tx.val("SELECT 1 FROM oap.idps WHERE entityid = :e", e=vals["entityid"]):
        raise errors.bad("An identity provider with that entityid exists already")
    if record is not None and vals.get("enabled"):
        _checked(tx, p, actor, record, body, vals["entityid"], [x for _p, x in certs])
        first = True if first is None else first        # the checked provider is named for first sign-ins (R94)
    idp_id = tx.val("INSERT INTO oap.idps (name, entityid) VALUES (:n, :e) RETURNING id",
                    n=vals["name"], e=vals["entityid"])
    _apply_idp(tx, idp_id, vals)
    _put_children(tx, idp_id, certs, endpoints, body)
    audit.write(tx, actor, "config.update", target="idp", new=vals["name"], detail={"idp_id": idp_id, "op": "create"})
    from . import idp_refresh
    idp_refresh.audit_trust(tx, actor, idp_id, None, "create")      # 3.0.1 F-019: its fingerprints and addresses
    _apply_first_sign_in(tx, p, actor, idp_id, first, to, before=before)
    return idp_id


def _apply_idp(tx, idp_id, vals):
    from ..db import ident
    for k, v in vals.items():
        tx.run("UPDATE oap.idps SET %s = :v, modified_at = now() WHERE id = :i" % ident(k, IDP_COLUMNS), v=v, i=idp_id)


def patch_idp(tx, p, actor, idp_id, body, record=None):
    from . import site
    _sysadmin(p)
    _writer(p)
    lastadmin.record_check(tx, actor)       # R92 (2): at least two active, one with no end date
    body = body or {}
    from ..auth import binding
    binding.lock(tx)
    before = binding.enabled_ids(tx)
    row = tx.one("SELECT * FROM oap.idps WHERE id = :i FOR UPDATE", i=idp_id)
    if row is None:
        raise errors.not_found()
    vals = _idp_values(body, False)
    first, to = _first_sign_in(body), _first_sign_in_to(body)
    certs, endpoints = _certs(body), _endpoints(body)
    if record is not None:
        enabled_after = vals.get("enabled", row["enabled"])
        turning_on = vals.get("enabled") and not row["enabled"]
        values_change = ("certs" in body or "endpoints" in body
                         or ("entityid" in vals and vals["entityid"] != row["entityid"]))
        if turning_on or (enabled_after and values_change):
            in_use = [x for _p, x in certs] if "certs" in body else \
                [r["x509"] for r in tx.all("SELECT x509 FROM oap.idp_certs WHERE idp_id = :i", i=idp_id)]
            _checked(tx, p, actor, record, body, vals.get("entityid", row["entityid"]), in_use, idp_id=idp_id)
            first = True if (turning_on and first is None) else first
    if vals.get("enabled") is False and row["enabled"] and \
            not tx.val("SELECT 1 FROM oap.idps WHERE enabled AND id <> :i", i=idp_id):
        raise errors.bad("This is the only enabled identity provider: enable another one first.")
    changed = {k: v for k, v in vals.items() if row[k] != v}
    from . import idp_refresh
    trusted = idp_refresh.trust_values(tx, idp_id)
    _apply_idp(tx, idp_id, changed)
    _put_children(tx, idp_id, certs, endpoints, body)
    idp_refresh.audit_trust(tx, actor, idp_id, trusted, "change")      # 3.0.1 F-019: old and new, when they differ
    for k, v in changed.items():
        audit.write(tx, actor, "config.update", target="idp.%s" % k, old=row[k], new=v, detail={"idp_id": idp_id})
    _apply_first_sign_in(tx, p, actor, idp_id, first, to, before=before)
    return site.get_idp(tx, p, idp_id, record)


def delete_idp(tx, p, actor, idp_id, first_to=None):
    _sysadmin(p)
    _writer(p)
    lastadmin.record_check(tx, actor)       # R92 (2): at least two active, one with no end date
    from ..auth import binding
    binding.lock(tx)
    row = tx.one("SELECT * FROM oap.idps WHERE id = :i FOR UPDATE", i=idp_id)
    if row is None:
        raise errors.not_found()
    if row["enabled"] and not tx.val("SELECT 1 FROM oap.idps WHERE enabled AND id <> :i", i=idp_id):
        raise errors.bad("This is the only enabled identity provider: it cannot be removed.")
    if tx.val("SELECT 1 FROM oap.user_identities WHERE idp_id = :i LIMIT 1", i=idp_id):
        raise errors.bad("People sign in through this identity provider: disable it instead.")
    from . import idp_refresh
    trusted = idp_refresh.trust_values(tx, idp_id)
    tx.run("DELETE FROM oap.idps WHERE id = :i", i=idp_id)
    idp_refresh.audit_trust(tx, actor, idp_id, trusted, "delete")      # 3.0.1 F-019: what it was trusted with
    audit.write(tx, actor, "config.update", target="idp", old=row["name"], detail={"idp_id": idp_id, "op": "delete"})
    _apply_first_sign_in(tx, p, actor, idp_id, False, first_to, removed=True)     # R94: another is named, or the removal is refused


def create_idp_source(tx, p, actor, body):
    _sysadmin(p)
    _writer(p)
    lastadmin.record_check(tx, actor)       # R92 (2): at least two active, one with no end date
    body = body or {}
    url = str(body.get("url") or "").strip()
    if not url.startswith("https://"):
        raise errors.bad("Incorrect value for url: an https address")
    auto = str(body.get("auto_refresh", 0)).strip().lower() in ("1", "true", "on", "yes")
    cert = _source_cert(body.get("signing_cert"))
    sid = tx.val("INSERT INTO oap.idp_sources (url, auto_refresh, signing_cert) VALUES (:u, :a, :c) RETURNING id",
                 u=url, a=auto, c=cert or None)
    audit.write(tx, actor, "config.update", target="idp_source", new=url,
                detail={"source_id": sid, "op": "create", "signing_cert_sha256": _fp(cert)})
    return sid


def _source_cert(raw):
    """signing_cert as stored (base64 DER), '' for none (F-001: the certificate a source's metadata is signed with)."""
    from . import idp_refresh
    if raw is None:
        return ""
    try:
        return idp_refresh.signing_cert(str(raw))
    except idp_refresh.RefreshError as ex:
        raise errors.bad("Incorrect value for signing_cert: %s" % ex) from None


def _fp(cert):
    from . import idp_refresh
    return idp_refresh.fingerprint(cert)


def may_refresh(p):
    _sysadmin(p)
    _writer(p)


def patch_idp_source(tx, p, actor, source_id, body):
    """Change a metadata source: enabled and auto_refresh. action=refresh fetches the metadata now; the router sends it to
    people/idp_refresh.py, which fetches outside the transaction (the daily idp-refresh job does the same)."""
    _sysadmin(p)
    _writer(p)
    lastadmin.record_check(tx, actor)       # R92 (2): at least two active, one with no end date
    body = body or {}
    row = tx.one("SELECT * FROM oap.idp_sources WHERE id = :i FOR UPDATE", i=source_id)
    if row is None:
        raise errors.not_found()
    action = body.get("action")
    for name in ("enabled", "auto_refresh"):
        if action == name or name in body:
            raw = body.get(name, body.get("value"))
            if raw is None:
                raise errors.bad("Incorrect value for %s" % name)
            new = str(raw).strip().lower() in ("1", "true", "on", "yes")
            if new != row[name]:
                if name == "enabled":
                    tx.run("UPDATE oap.idp_sources SET enabled = :v WHERE id = :i", v=new, i=source_id)
                else:
                    tx.run("UPDATE oap.idp_sources SET auto_refresh = :v WHERE id = :i", v=new, i=source_id)
                audit.write(tx, actor, "config.update", target="idp_source.%s" % name, old=row[name], new=new,
                            detail={"source_id": source_id})
    if "signing_cert" in body:
        # set, replace or clear ('') the certificate the source's metadata must be signed with (F-001)
        cert = _source_cert(body.get("signing_cert"))
        if cert != (row.get("signing_cert") or ""):
            tx.run("UPDATE oap.idp_sources SET signing_cert = :c WHERE id = :i", c=cert or None, i=source_id)
            audit.write(tx, actor, "config.update", target="idp_source.signing_cert",
                        old=_fp(row.get("signing_cert")), new=_fp(cert), detail={"source_id": source_id})
    from . import idp_refresh
    return idp_refresh.shape(tx.one("SELECT * FROM oap.idp_sources WHERE id = :i", i=source_id))


def delete_idp_source(tx, p, actor, source_id):
    _sysadmin(p)
    _writer(p)
    lastadmin.record_check(tx, actor)       # R92 (2): at least two active, one with no end date
    row = tx.one("SELECT * FROM oap.idp_sources WHERE id = :i", i=source_id)
    if row is None:
        raise errors.not_found()
    tx.run("DELETE FROM oap.idp_sources WHERE id = :i", i=source_id)
    audit.write(tx, actor, "config.update", target="idp_source", old=row["url"],
                detail={"source_id": source_id, "op": "delete"})
