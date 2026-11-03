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
    timezone: str = "America/Chicago"
    files_root: str = "/var/lib/oap/files"
    api_key_pepper_file: str = "/etc/oap/apikey.pepper"
    secret_key_file: str = "/etc/oap/secret.key"
    saml_sp_key: str = "/etc/oap/saml/sp.key"
    saml_sp_crt: str = "/etc/oap/saml/sp.crt"
    saml_sp_entity_id: str = ""     # empty: the metadata URL, <base_url><root_path>/auth/saml/metadata
    pool_size: int = 10
    log_level: str = "INFO"
    rate_burst: int = 60            # requests in any one second, per key or session
    rate_sustained: int = 20        # refill per second; 0 in either turns the limits off (tests only)
    rate_downloads: int = 200       # file downloads per second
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
    # Where a replication reads 2.x (oap/sync). Read here like every other path, so a run started by hand
    # with only the settings file finds the same sources as a service whose environment was filled from it.
    source_db_env: str = ""         # the read-only 2.x account's env file
    source_uploads_dir: str = ""    # eLabFTW's upload folder, mounted read-only
    source_api_base: str = ""       # eLabFTW's API, the second source for file bytes
    source_api_key_env: str = ""    # the name of the environment variable holding that API's key
    extra: dict = field(default_factory=dict)

    # -- database connection parameters, from a postgresql:// URL with no password --------------
    def db_params(self):
        u = urlparse(self.database_url)
        if u.scheme not in ("postgresql", "postgres"):
            raise ValueError("OAP_DATABASE_URL must be a postgresql:// URL")
        if u.password:
            # There is no database password. Refuse rather than use one.
            raise ValueError("OAP_DATABASE_URL must not carry a password (peer authentication only)")
        q = parse_qs(u.query)
        host = (q.get("host") or [None])[0] or u.hostname
        params = {"database": (u.path or "/").lstrip("/") or "lablynx_one",
                  "user": u.username or _os_user()}
        if host and not host.startswith("/"):
            # TCP would ask for a password (the server's PostgreSQL setup); LabLynx OAP uses the socket.
            raise ValueError("OAP_DATABASE_URL must use the local socket, not a TCP host")
        sock_dir = host or "/var/run/postgresql"
        params["unix_sock"] = os.path.join(sock_dir, ".s.PGSQL.%s" % (u.port or 5432))
        return params

    @property
    def database_name(self):
        return self.db_params()["database"]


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
    "OAP_POOL_SIZE": "pool_size",
    "OAP_LOG_LEVEL": "log_level",
    "OAP_RATE_BURST": "rate_burst",
    "OAP_RATE_SUSTAINED": "rate_sustained",
    "OAP_RATE_DOWNLOADS": "rate_downloads",
    "OAP_MAIL_CATCHER": "mail_catcher",
    "OAP_SESSION_COOKIE_PATH": "session_cookie_path",
    "OAP_SESSION_COOKIE_HOST_PREFIX": "session_cookie_host_prefix",
    "OAP_APPS_DOMAIN": "apps_domain",
    "OAP_APPS_HOST_PREFIX": "apps_host_prefix",
    "OAP_WEB_SETTINGS_FILE": "web_settings_file",
    "OAP_ACT_WRITES_ON_LIVE_SESSION": "act_writes_on_live_session",
    "OAP_SOURCE_DB_ENV": "source_db_env",
    "OAP_SOURCE_UPLOADS_DIR": "source_uploads_dir",
    "OAP_SOURCE_API_BASE": "source_api_base",
    "OAP_SOURCE_API_KEY_ENV": "source_api_key_env",
}
LOOPBACK = ("127.0.0.1", "localhost")
_INTS = {"pool_size", "rate_burst", "rate_sustained", "rate_downloads"}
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
    for k, v in (overrides or {}).items():
        setattr(s, k, v)
    s.root_path = (s.root_path or "").rstrip("/")
    s.base_url = s.base_url.rstrip("/")
    s.db_params()  # validates: no password, socket only
    if s.mail_catcher:
        catcher_address(s.mail_catcher)
    _cookie_rules(s)
    return s
