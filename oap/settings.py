# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Process settings: read from an env file, then the process environment.

The env file is /etc/oap/oap.env on an installed server (_MAP below lists its keys), or
whatever OAP_ENV_FILE names. It holds paths, the base URL and the time zone. It never holds a
database password: the database is reached over the local socket with peer authentication, so there is
no password to leak.
"""
import datetime as dt
import json
import os
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse, parse_qs

DEFAULT_ENV_FILE = "/etc/oap/oap.env"

# THE ONE DATE the platform's old names stop working (Charter Article 4.3). Until the end of this day
# (UTC), a request to an old route under the platform's former API prefix answers a permanent
# redirect to the same route under /api/v2/oap (api/old_names.py), and the record kind values the
# routes took before (Charter 7.1, 7.2) are still accepted. From the next day the old routes
# answer 404 and the old values are refused like any unknown value. It is 90 days from the day the
# change went live (2026-10-30). Change it here and nowhere else; a test may pass another date
# through Settings(old_names_until=...).
OLD_NAMES_UNTIL = dt.date(2027, 1, 28)


def read_env_file(path):
    """KEY=VALUE lines; blank lines and # comments ignored; optional surrounding quotes removed."""
    out = {}
    if not path or not os.path.exists(path):
        return out
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                v = v[1:-1]
            out[k.strip()] = v
    return out


@dataclass
class Settings:
    database_url: str = "postgresql:///lablynx_one"
    db_schema: str = "oap"
    base_url: str = "http://127.0.0.1:8710"
    root_path: str = ""
    timezone: str = "UTC"                  # an installation with no OAP_TIMEZONE reads end dates and times in UTC (#103 R113 (3))
    files_root: str = "/var/lib/oap/files"
    api_key_pepper_file: str = "/etc/oap/apikey.pepper"
    secret_key_file: str = "/etc/oap/secret.key"
    saml_sp_key: str = "/etc/oap/saml/sp.key"
    saml_sp_crt: str = "/etc/oap/saml/sp.crt"
    saml_sp_entity_id: str = ""     # empty: the metadata URL, <base_url><root_path>/auth/saml/metadata
    saml_authn_context: str = ""    # space-separated AuthnContextClassRef values the sign-in request names
    # space-separated AuthnContextClassRef values that prove a multi-factor sign-in; every sign-in must carry one.
    # Empty means the default (auth/saml.MFA_DEFAULT): the check itself cannot be turned off (#103 R95 (5)).
    # Only on an installation WITHOUT a setup record: with one, the values listed for each provider in the record or its
    # checked entries are the only ones that count, and this setting never does (#103 R95 (1), (2), (6)).
    saml_mfa_classes: str = ""
    pool_size: int = 10
    db_wait_seconds: int = 120      # how long a start waits for the database before it fails
    log_level: str = "INFO"
    rate_burst: int = 60            # requests in any one second, per key or session
    rate_sustained: int = 20        # refill per second; 0 in either turns the limits off (tests only)
    rate_downloads: int = 200       # file downloads per second
    rate_site_burst: int = 0        # a site-scope key's own class (#103 R121); 0 is R42's numbers (rate_burst,
    rate_site_sustained: int = 0    # rate_sustained) until a server sets its own
    # Refused tries (#103 R108): the numbers are set after they are measured, so they start as settings with these defaults.
    refused_groups_per_minute: int = 200   # new groups saved per minute; the rest go into one counted overflow group
    refused_hold_days: int = 0             # how long refused tries are kept; 0 is no end until the client chooses one
    refused_remover_url: str = ""          # the protected account's connection, used only by `oap refused-remove`
    export_max_mb: int = 1024       # the attachments one ZIP or .eln export may carry, in MB (written to a spool file)
    import_max_records: int = 10000  # the records one .eln import may create (as a CSV import's rows); 0 for no limit
    old_names_until: dt.date = OLD_NAMES_UNTIL     # see OLD_NAMES_UNTIL above
    # An install that must never send real mail names its local catcher here, host:port on this machine.
    # Every message then goes to it, whatever the mail settings stored in the database say.
    mail_catcher: str = ""
    # Where the session cookie applies. Left empty it is the root path, or / with no root path, so it never
    # reaches anything else on the host. An install names / when LabLynx.One's backend, on the same host,
    # reads it, and names its own path when it shares a hostname with another install.
    session_cookie_path: str = ""
    # Where applications answer. The hosts themselves come from the server's web settings (oap-web.json):
    # these two say what an install expects to find there, and it will not start if the file says otherwise.
    apps_domain: str = ""
    apps_host_prefix: str = ""
    web_settings_file: str = ""     # root-owned; never reachable from an API route or the database
    # The protected credential record of the installation write lock (#103 R115 (4), (6); #111 R72): which write-lock
    # credential is the current one and which have ended. Outside the database and its backups, so no restore changes it;
    # written only by `oap setup-write-lock-credential` and the manual restore's first step. Missing or unreadable, the
    # installation is locked.
    write_lock_record_file: str = "/etc/oap/write-lock/record.json"
    # A lablynxone stack's own site: the stack's front serves this one application on the stack's site,
    # with the platform on that same site at /oap, so a ticket for it goes back to that site. Set by the stack file, as the
    # Host's LABLYNXONE_SITE_APP and LABLYNXONE_SITE_ADDRESS are, never by an API caller. Both or neither.
    site_app: str = ""
    site_address: str = ""
    site_signin_prefix: str = "/oap"   # where the front publishes the Platform on the site: the sign-in is handed back here
    # D.4017: the path on the stack's site that a ticket for the site's application comes back to (empty: the site's root).
    # For a site whose root is a page of its own, such as the demo's Welcome Page, with the application's ticket page elsewhere.
    site_ticket_path: str = ""
    # The __Host- names for the session and sign-in cookies, wherever the cookie's path is /: a host to itself, or a
    # host shared only with the one named application. A browser then refuses one set by any other host. An install
    # whose cookie must carry a path keeps the plain names, and so does one whose neighbor on the host reads the plain name.
    session_cookie_host_prefix: bool = False
    # Every write made with a browser session needs the session's forged-request token. On unless an
    # installation's settings file turns it off, so a new installation is protected. API keys are unaffected.
    # A write made for a person needs an open application session, so a key alone writes as nobody. With this on, in the
    # settings file alone, a write by an application with no package on the record needs only the person's live session.
    # It is for an install whose application cannot redeem a ticket yet, and it never covers a read.
    act_writes_on_live_session: bool = False
    # The installation's total memory for units: a ceiling whose memory would pass it cannot be approved. The
    # Host holds its own setting of the same name again on every start; an install writes the same number in both.
    units_memory_mb: int = 4096
    # Under the lablynxone stack the database is a service of its own, reached over its private network with a password:
    # a file holding that password, never the password itself (a Swarm secret, /run/secrets/...). Empty on a server whose
    # PostgreSQL is local, which stays peer-only through the socket.
    database_password_file: str = ""
    # What a new client server sets up for itself at start (oap/start.py). Each is used only while the
    # platform lacks what it names, so an installation already set up by hand never changes. The Host's key is a
    # secret: it is never printed, so it is left out of the settings' repr.
    host_key: str = field(default="", repr=False)
    idp_metadata_url: str = ""
    first_admin_email: str = ""
    # Private networks an administrator-set address may still reach (an installation's own identity provider or
    # timestamping authority): addresses or networks, comma-separated. Empty refuses every one (oap/outbound.py).
    outbound_allow: str = ""
    # A file holding the token a monitor sends to /metrics as "Authorization: Bearer <token>" (a Swarm secret). Empty:
    # /metrics answers only this machine's loopback. A named file that is empty or cannot be read refuses every token.
    metrics_token_file: str = ""
    # D.3996: the web servers in front whose X-Forwarded-For names the caller (oap/proxies.py): addresses, networks or DNS
    # names (tasks.<stack>_front), comma-separated. Empty: no forwarded address is believed by the Platform itself.
    trusted_proxies: str = ""
    extra: dict = field(default_factory=dict)
    # The outside audit copy's place, when the process that made these settings already holds one (a test's storage
    # stand-in). Never read from a settings file: a running installation opens its place from OAP_AUDIT_COPY_*
    # (oap/audit/outside.py, #103 R86 (4)).
    audit_copy_place: object = field(default=None, repr=False, compare=False)

    # -- database connection parameters, from a postgresql:// URL with no password --------------
    def db_params(self):
        """The socket and peer authentication; or, only with OAP_DATABASE_PASSWORD_FILE, a TCP host and the password read
        from that file. A password written in the URL is refused either way."""
        u = urlparse(self.database_url)
        if u.scheme not in ("postgresql", "postgres"):
            raise ValueError("OAP_DATABASE_URL must be a postgresql:// URL")
        if u.password:
            # There is no database password. Refuse rather than use one.
            raise ValueError("OAP_DATABASE_URL must not carry a password (peer authentication only)")
        q = parse_qs(u.query)
        host = (q.get("host") or [None])[0] or u.hostname
        if is_release(self):
            _release_database_rules(q, host)
        params = {"database": (u.path or "/").lstrip("/") or "lablynx_one",
                  "user": u.username or _os_user()}
        if host and not host.startswith("/"):
            if not self.database_password_file:
                # TCP would ask for a password (the server's PostgreSQL setup); without a password file, the socket.
                raise ValueError("OAP_DATABASE_URL must use the local socket, not a TCP host, unless OAP_DATABASE_PASSWORD_FILE names a password file")
            try:
                with open(self.database_password_file, encoding="utf-8") as fh:
                    password = fh.read().strip()
            except OSError as e:
                raise ValueError("OAP_DATABASE_PASSWORD_FILE cannot be read: %s" % e.strerror)
            if not password:
                raise ValueError("OAP_DATABASE_PASSWORD_FILE is empty")
            params.update(host=host, port=int(u.port or 5432), password=password)
            params.update(_tls(q))
            return params
        sock_dir = host or "/var/run/postgresql"
        params["unix_sock"] = os.path.join(sock_dir, ".s.PGSQL.%s" % (u.port or 5432))
        return params

    @property
    def database_name(self):
        return self.db_params()["database"]


SSL_MODES = ("disable", "require", "verify-ca", "verify-full")


def _tls(q):
    """TLS on the database link over TCP, as libpq names it in the URL: ?sslmode=verify-full and
    sslrootcert=<CA file>. verify-full checks the certificate and the host name, verify-ca the certificate only, require
    encrypts without checking either. Without sslmode the link is as before, in clear, which is only right on a private
    network nobody else can observe (the Security Guide says so). Answers what the connection is given: an SSL context
    (for pg8000) and the two words (for pg_dump, pg_restore and psql, as PGSSLMODE and PGSSLROOTCERT)."""
    mode = ((q.get("sslmode") or [""])[0] or "").strip().lower()
    root = ((q.get("sslrootcert") or [""])[0] or "").strip()
    if not mode or mode == "disable":
        return {}
    if mode not in SSL_MODES:
        raise ValueError("OAP_DATABASE_URL's sslmode must be one of %s" % ", ".join(SSL_MODES))
    import ssl
    if mode == "require":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        if root and not os.path.isfile(root):
            raise ValueError("OAP_DATABASE_URL's sslrootcert cannot be read: %s" % root)
        ctx = ssl.create_default_context(cafile=root or None)
        ctx.check_hostname = mode == "verify-full"
    return {"ssl_context": ctx, "_sslmode": mode, "_sslrootcert": root}


class ReleaseRefused(ValueError):
    """A setting a release installation refuses (R98, R99). A start never goes on past it, and never hides it."""


def is_release(s):
    """A release installation is one that has a setup record (#103 R93 (2)): its file is named in the settings. A
    demonstration server or a test has none and keeps its present rules (R98, R99)."""
    return bool(((getattr(s, "extra", None) or {}).get("OAP_SETUP_RECORD_FILE") or "").strip())


def _release_database_rules(q, host):
    """#103 R99 (1): on a release installation every connection to the database, from the API, the worker, the backup
    service and every command, is over the network, encrypted, and checks the server's certificate and its name
    (sslmode=verify-full). There is no exception: not a database on the same server, not one on the customer's own
    network. A local socket cannot be checked, so it is refused too."""
    if not host or host.startswith("/"):
        raise ReleaseRefused("OAP_DATABASE_URL on a release installation must name a database host and use sslmode=verify-full: "
                         "a local socket cannot be encrypted or checked (R99)")
    mode = ((q.get("sslmode") or [""])[0] or "").strip().lower()
    if mode != "verify-full":
        raise ReleaseRefused("OAP_DATABASE_URL on a release installation must carry sslmode=verify-full (R99); it has %r" % (mode or "none"))


def _os_user():
    import pwd
    return pwd.getpwuid(os.getuid()).pw_name


_MAP = {
    "OAP_DATABASE_URL": "database_url",
    "OAP_BASE_URL": "base_url",
    "OAP_ROOT_PATH": "root_path",
    "OAP_TIMEZONE": "timezone",
    "OAP_FILES_ROOT": "files_root",
    "OAP_API_KEY_PEPPER_FILE": "api_key_pepper_file",
    "OAP_SECRET_KEY_FILE": "secret_key_file",
    "OAP_SAML_SP_KEY": "saml_sp_key",
    "OAP_SAML_SP_CRT": "saml_sp_crt",
    "OAP_SAML_SP_ENTITY_ID": "saml_sp_entity_id",
    "OAP_SAML_AUTHN_CONTEXT": "saml_authn_context",
    "OAP_SAML_MFA_CLASSES": "saml_mfa_classes",
    "OAP_POOL_SIZE": "pool_size",
    "OAP_DB_WAIT_SECONDS": "db_wait_seconds",
    "OAP_LOG_LEVEL": "log_level",
    "OAP_RATE_BURST": "rate_burst",
    "OAP_RATE_SUSTAINED": "rate_sustained",
    "OAP_RATE_DOWNLOADS": "rate_downloads",
    "OAP_RATE_SITE_BURST": "rate_site_burst",
    "OAP_RATE_SITE_SUSTAINED": "rate_site_sustained",
    "OAP_REFUSED_GROUPS_PER_MINUTE": "refused_groups_per_minute",
    "OAP_REFUSED_HOLD_DAYS": "refused_hold_days",
    "OAP_REFUSED_REMOVER_URL": "refused_remover_url",
    "OAP_EXPORT_MAX_MB": "export_max_mb",
    "OAP_IMPORT_MAX_RECORDS": "import_max_records",
    "OAP_MAIL_CATCHER": "mail_catcher",
    "OAP_SESSION_COOKIE_PATH": "session_cookie_path",
    "OAP_SESSION_COOKIE_HOST_PREFIX": "session_cookie_host_prefix",
    "OAP_APPS_DOMAIN": "apps_domain",
    "OAP_APPS_HOST_PREFIX": "apps_host_prefix",
    "OAP_WEB_SETTINGS_FILE": "web_settings_file",
    "OAP_WRITE_LOCK_RECORD_FILE": "write_lock_record_file",
    "OAP_SITE_APP": "site_app",
    "OAP_SITE_ADDRESS": "site_address",
    "OAP_SITE_SIGNIN_PREFIX": "site_signin_prefix",
    "OAP_SITE_TICKET_PATH": "site_ticket_path",
    "OAP_ACT_WRITES_ON_LIVE_SESSION": "act_writes_on_live_session",
    "OAP_UNITS_MEMORY_MB": "units_memory_mb",
    "OAP_DATABASE_PASSWORD_FILE": "database_password_file",
    "OAP_HOST_KEY": "host_key",
    "OAP_IDP_METADATA_URL": "idp_metadata_url",
    "OAP_FIRST_ADMIN_EMAIL": "first_admin_email",
    "OAP_OUTBOUND_ALLOW": "outbound_allow",
    "OAP_METRICS_TOKEN_FILE": "metrics_token_file",
    "OAP_TRUSTED_PROXIES": "trusted_proxies",
}
LOOPBACK = ("127.0.0.1", "localhost")
_INTS = {"pool_size", "db_wait_seconds", "rate_burst", "rate_sustained", "rate_downloads", "rate_site_burst", "rate_site_sustained", "refused_groups_per_minute", "refused_hold_days", "units_memory_mb", "export_max_mb", "import_max_records"}
_OPT_IN = {"session_cookie_host_prefix", "act_writes_on_live_session"}      # off when empty as well: the change of names is asked for, never assumed
_OFF = ("0", "false", "no", "off")


def catcher_address(text):
    """(host, port) of a mail catcher, which must be on this machine, or ValueError."""
    host, sep, port = (text or "").strip().rpartition(":")
    if not sep or host not in LOOPBACK or not port.isdigit():
        raise ValueError("OAP_MAIL_CATCHER must be host:port on this machine")
    return host, int(port)


def read_web_settings(path):
    """The server's web settings as a dict. {} when no file is named or it is not there: nothing then opens. A file
    that is there and cannot be read is an error, because it may be the one that closes something."""
    if not path or not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as fh:
        web = json.load(fh)
    if not isinstance(web, dict):
        raise ValueError("%s is not a settings file" % path)
    return web


SITE_APP_NAME = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*\Z")      # an application name, as packages/manifest.py NAME


def stack_site(s):
    """(application, host) where the stack names the one application its front serves on its own site, else None. One
    set without the other, or either malformed, is a ValueError: the platform does not start on half a setting, as the
    Host does not."""
    app, address = (s.site_app or "").strip(), (s.site_address or "").strip()
    if not app and not address:
        return None
    got = urlparse(address)
    if (not SITE_APP_NAME.match(app) or got.scheme != "https" or not got.hostname or got.path not in ("", "/")
            or got.params or got.query or got.fragment or got.username or got.password or got.port):
        raise ValueError("OAP_SITE_APP=%r and OAP_SITE_ADDRESS=%r: both are needed, an application's name and https://<host> "
                         "with no path" % (app, address))
    return app, got.hostname.lower()


SIGNIN_PREFIX = re.compile(r"(/[A-Za-z0-9._~-]+)*")


def _site_rules(s):
    """Refuse to start when the stack puts LabLynx.One on a site other than this platform's own host without the __Host-
    cookie names. The sign-in hand-over to that site needs them, so without them nobody could sign in
    there; that is a half-configured stack, ruled out, and it is said at start rather than found at sign-in."""
    if not SIGNIN_PREFIX.fullmatch(s.site_signin_prefix or "") or ".." in (s.site_signin_prefix or ""):
        raise ValueError("OAP_SITE_SIGNIN_PREFIX=%r: it is a path such as /oap, with no trailing slash (or empty for the "
                         "site's root)" % s.site_signin_prefix)
    named = stack_site(s)
    path = s.site_ticket_path or ""
    if path and (not SIGNIN_PREFIX.fullmatch(path) or ".." in path.split("/") or not named):     # D.4017
        raise ValueError("OAP_SITE_TICKET_PATH=%r: it is a path on the stack's site such as /eln-ai/one/ticket, with no "
                         "trailing slash, '..', query or fragment, and only with OAP_SITE_APP and OAP_SITE_ADDRESS (or "
                         "empty for the site's root)" % path)
    if named and named[1] != (urlparse(s.base_url).hostname or "").lower() and not s.session_cookie_host_prefix:
        raise ValueError("OAP_SITE_ADDRESS puts %s on %s, another host than this platform's own, and signing in there "
                         "needs OAP_SESSION_COOKIE_HOST_PREFIX=1" % (named[0], named[1]))


def _cookie_rules(s):
    """Refuse to start rather than sign people in with a cookie a browser would drop, or none that holds."""
    if s.session_cookie_host_prefix:
        if (s.session_cookie_path or s.root_path or "/") != "/":
            raise ValueError("OAP_SESSION_COOKIE_HOST_PREFIX needs the session cookie's path to be /: a browser drops a __Host- cookie with any other")
        if not s.base_url.startswith("https://"):
            raise ValueError("OAP_SESSION_COOKIE_HOST_PREFIX needs an https base address: a browser drops a __Host- cookie sent over anything else")
    if s.web_settings_file and not os.path.exists(s.web_settings_file):
        raise ValueError("OAP_WEB_SETTINGS_FILE names %s, which is missing" % s.web_settings_file)
    try:
        web = read_web_settings(s.web_settings_file)
    except (OSError, ValueError) as e:
        raise ValueError("OAP_WEB_SETTINGS_FILE cannot be read: %s" % e)
    here = urlparse(s.base_url).hostname
    if web and here not in [web.get("platform_host")] + list(web.get("other_platform_hosts") or []):
        raise ValueError("OAP_BASE_URL is at %s, and the web settings are for %s: every rule there would judge the wrong host" % (here, web.get("platform_host")))
    if web.get("shared_site") and not s.session_cookie_host_prefix:
        raise ValueError("The web settings put applications on this platform's site, which needs OAP_SESSION_COOKIE_HOST_PREFIX")
    if web.get("own_host_application") and not s.session_cookie_host_prefix:
        raise ValueError("The web settings put an application on this platform's own host, which needs OAP_SESSION_COOKIE_HOST_PREFIX")
    for attr, key, name in (("apps_domain", "apps_domain", "OAP_APPS_DOMAIN"), ("apps_host_prefix", "host_prefix", "OAP_APPS_HOST_PREFIX")):
        if web and getattr(s, attr) and getattr(s, attr) != web.get(key, ""):
            raise ValueError("%s says %s, and the web settings say %s" % (name, getattr(s, attr), web.get(key, "")))


def _release_rules(s):
    """#103 R98: on a release installation no process setting turns off a required protection. The older act-for setting
    OAP_ACT_WRITES_ON_LIVE_SESSION is never available there (R65 (11)), and the request limits (R42) cannot be set to 0,
    which is for tests only. The platform refuses to start rather than run without them. (The database link is checked
    by db_params, R99.)"""
    if not is_release(s):
        return
    if not s.session_cookie_host_prefix:
        raise ReleaseRefused("OAP_SESSION_COOKIE_HOST_PREFIX cannot be off on a release installation: its session and "
                             "sign-in cookies carry the __Host- names, so no other host can set them (3.0.2 F-019)")
    if s.act_writes_on_live_session:
        raise ReleaseRefused("OAP_ACT_WRITES_ON_LIVE_SESSION is not available on a release installation (R98)")
    if s.rate_burst <= 0 or s.rate_sustained <= 0:
        raise ReleaseRefused("OAP_RATE_BURST and OAP_RATE_SUSTAINED cannot be 0 on a release installation: that turns the "
                         "request limits off (R98)")


def load(env_file=None, overrides=None):
    env_file = env_file or os.environ.get("OAP_ENV_FILE") or DEFAULT_ENV_FILE
    values = read_env_file(env_file)
    for k in _MAP:
        if k in os.environ:
            values[k] = os.environ[k]
    s = Settings()
    for k, v in values.items():
        attr = _MAP.get(k)
        if attr is None:
            s.extra[k] = v
            continue
        if attr in _OPT_IN:
            v = str(v).strip().lower() not in _OFF + ("",)
        setattr(s, attr, int(v) if attr in _INTS else v)
    if is_release(s) and "OAP_SESSION_COOKIE_HOST_PREFIX" not in values:
        # 3.0.2 review F-019 (ASVS V3.3.1, V3.3.3): a release installation uses the __Host- names without asking, and
        # _release_rules refuses one that turns them off. Without a setup record (a scratch, development or test
        # installation) they stay opt-in.
        s.session_cookie_host_prefix = True
    for k, v in (overrides or {}).items():
        setattr(s, k, v)
    s.root_path = (s.root_path or "").rstrip("/")
    s.base_url = s.base_url.rstrip("/")
    s.db_params()  # validates: no password, socket only
    if s.mail_catcher:
        catcher_address(s.mail_catcher)
    _cookie_rules(s)
    _site_rules(s)
    _release_rules(s)
    return s
