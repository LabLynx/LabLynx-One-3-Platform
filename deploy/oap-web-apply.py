#!/usr/bin/python3 -I
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Apply LabLynx OAP Host's web routes. STAGED FOR DEV/OPS: install as
/usr/local/lib/oap/oap-web-apply.py, root:root, 0755. Run only by oap-web-apply.service, as root.

The Host may write route files and nothing else in the web server's settings. This step is the check
between the two. A route file is untrusted: each is held to a strict shape, and what reaches nginx is built
here from the checked values, never copied. A copy of the old settings is kept in private scratch space, the
new ones go in, `nginx -t` judges the whole server, and a refusal puts the old files back. Exit 0 means
applied and reloaded. Exit 3 means the server's own settings do not hold, so every application's file is gone and
nginx reloaded: a broken publisher list closes what was open. The platform's own paths stay on a host it shares with the
one named application, when the settings can still be read. Any other exit means nothing changed. The unit lets this write only its own folder,
and that folder is a mount point there, so it is emptied and filled, never removed or put beside anything.

Each application is a whole server block on a host of its own, because a script served on the platform's origin
can do whatever the person opening it can. Where it answers comes from the server's own settings, SITE_FILE, and
never from a route file. So a route file cannot claim a host, a certificate or the one exception. With no valid
settings, nothing opens. The folder is included at the http level, beside a catch-all that answers 404 for names
that are no application.

What an application's server needs of its route comes from its sealed manifest, through the route file: streaming,
an upload size, a read timeout and websockets. Each is held to its type here and written from the checked number or
switch, never copied. Every application's server is told the host and scheme the browser used, set here, so a value the
browser sends never reaches it. A package's docs folder is unpacked beside its browser files and is never served: the
root of an application's address is its browser folder alone.
"""
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

ROUTES = "/etc/oap-host/routes"
OUTPUT = "/etc/nginx/oap-apps.d"
SITE_FILE = "/usr/local/lib/oap/oap-web.json"
NGINX = "/usr/sbin/nginx"
RELOAD = ["/usr/bin/systemctl", "reload", "nginx.service"]
APP = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*\Z")
VERSION = re.compile(r"^[0-9]+(\.[0-9]+){0,3}\Z")
LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
HOST = re.compile(r"^%s(\.%s)+\Z" % (LABEL, LABEL))
PREFIX = re.compile(r"^[a-z0-9-]*\Z")
FILE_PATH = re.compile(r"^/[A-Za-z0-9._/-]+\Z")
SERVER_PATH = re.compile(r"^/[a-z0-9]+(-[a-z0-9]+)*/\Z")
PLATFORM_PATHS = ("/api/", "/auth/")
PORT_LOW, PORT_HIGH = 18200, 64999
ROUTE_FLAGS = ("streaming", "websockets")
ROUTE_NUMBERS = {"upload_mb": 10240, "read_timeout_seconds": 86400}     # the most each may say, as the manifest's own
LABEL_LIMIT = 63
CLOSED = 3          # the server's own settings do not hold, so every application's file is gone
OFF = ("", "0", "false", "no", "off")

# An add_header in a location replaces these rather than adding to them, so the platform's paths in the exception's
# block, which send their own policy, each set headers of their own. No Content-Security-Policy goes on those: the
# sign-in page posts to the identity provider. They hide the platform's Cross-Origin-Resource-Policy and add one here,
# so nginx's own 502 and 413 carry it too and no answer carries two.
PAGE_HEADERS = """    add_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'" always;
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "no-referrer" always;
"""
# No credential reaches an application's server, and nothing it answers can set one or change the page's rules.
# A browser applies Clear-Site-Data to the whole registrable domain, __Host- cookies included.
# X-Accel-Redirect would let an answer make nginx fetch another location of this block with the person's own headers.
TO_APPLICATION = """        proxy_pass http://127.0.0.1:{port}/;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Cookie "";
        proxy_set_header Authorization "";
        proxy_hide_header Set-Cookie;
        proxy_hide_header Content-Security-Policy;
        proxy_hide_header Strict-Transport-Security;
        proxy_hide_header Clear-Site-Data;
        proxy_ignore_headers X-Accel-Redirect;
"""
TO_PLATFORM = """        proxy_pass http://127.0.0.1:{port}{path};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Request-Id $request_id;
        proxy_read_timeout 120s;
        client_max_body_size 100m;
        proxy_hide_header Cross-Origin-Resource-Policy;
        add_header Strict-Transport-Security "max-age=31536000" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header Referrer-Policy "no-referrer" always;
        add_header X-Frame-Options "DENY" always;
        add_header Cross-Origin-Resource-Policy "same-origin" always;
"""


class Bad(Exception):
    pass


class Closed(Bad):
    """The server's own settings do not hold, so nothing may stay open. A bad route alone is only Bad."""


def read_site():
    try:
        with open(SITE_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError) as e:
        raise Closed("the web settings at %s cannot be read, so no route opens: %s" % (SITE_FILE, e))


def same_site(a, b):
    """No public-suffix list here, so this errs toward refusing: other.co.uk and platform.co.uk count as one site."""
    return a.split(".")[-2:] == b.split(".")[-2:]


def platform_hosts(site):
    """Every host that holds a person's session here. Admin may hold sessions on a host beside platform_host, and each
    is judged the same way, or an install would see that host's domain as another site."""
    return [site["platform_host"]] + list(site.get("other_platform_hosts") or [])


def certificate_files(entry, who):
    """The certificate and key an entry names, each a plain path to a file that exists."""
    found = []
    for key in ("certificate", "certificate_key"):
        path = entry.get(key)
        if not isinstance(path, str) or not FILE_PATH.match(path):
            raise Bad("%s has no valid %s" % (who, key))
        if not os.path.isfile(path):
            raise Bad("%s names %s, which is missing" % (who, path))
        found.append(path)
    return found


def publishers_on_file(site):
    try:
        with open(site.get("publishers_file") or "", encoding="utf-8") as fh:
            return [p["key_id"] for p in json.load(fh)["publishers"]]
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise Bad("the publisher file cannot be read, so the shared site is closed: %s" % e)


def shared_site_holds(site):
    own = site.get("own_publishers")
    if not isinstance(own, list) or not own:
        raise Bad("the shared site has an empty list of own publishers")
    foreign = sorted(k for k in publishers_on_file(site) if k not in own)
    if foreign:
        raise Bad("the shared site is closed: publisher %s is not on the own list" % ", ".join(foreign))


def platform_has_the_prefix(site):
    """The platform's own settings, read as the platform reads them: a browser's site boundary is no wall here, so its
    cookies must be the kind a neighbor cannot plant. The last line for the key wins, and a comment is no setting."""
    path = site.get("platform_env")
    if not isinstance(path, str) or not FILE_PATH.match(path):
        raise Bad("the web settings do not name the platform's settings file, so its session cookie cannot be judged")
    value = ""
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                key, sep, text = line.strip().partition("=")
                if sep and key.strip() == "OAP_SESSION_COOKIE_HOST_PREFIX":
                    value = text.strip().strip("'\"")
    except OSError as e:
        raise Bad("the platform's settings cannot be read: %s" % e)
    if value.lower() in OFF:
        raise Bad("%s does not turn on OAP_SESSION_COOKIE_HOST_PREFIX, so a neighbor could plant a session cookie" % path)


def other_organizations_hold(site):
    """On a domain that also carries another organization's installation, LabLynx's key is the only one on the list."""
    key = site.get("lablynx_publisher")
    if not isinstance(key, str) or not key or site.get("own_publishers") != [key]:
        raise Bad("this domain carries another organization's installation, so the own list must be LabLynx's publisher key and no other")


def exception_of(site):
    """The application named to answer at the platform's own host, checked, or None."""
    named = site.get("own_host_application")
    if not named:
        return None
    if not isinstance(named, dict) or not isinstance(named.get("app"), str) or not APP.match(named["app"]):
        raise Bad("the exception names no application")
    path, port = named.get("server_path"), named.get("platform_port")
    if not isinstance(path, str) or not SERVER_PATH.match(path) or path in PLATFORM_PATHS:
        raise Bad("the exception's server path must be one plain path segment of its own, not %r" % path)
    if not isinstance(port, int) or isinstance(port, bool) or not 1024 <= port < PORT_LOW:
        raise Bad("the exception has no valid platform port")
    if not site.get("own_publishers"):
        raise Bad("the exception needs a list of own publishers")
    return named


def checked_site(site):
    """Refuses settings no application can open under. Returns them. Each refusal here closes what is open."""
    try:
        return judged_site(site)
    except Closed:
        raise
    except Bad as e:
        raise Closed(str(e))


def judged_site(site):
    if not isinstance(site, dict):
        raise Bad("the web settings are not valid")
    domain, platform = site.get("apps_domain"), site.get("platform_host")
    if not isinstance(domain, str) or not HOST.match(domain):
        raise Bad("no applications domain is set, so no route opens")
    if not isinstance(platform, str) or not HOST.match(platform):
        raise Bad("the platform's host is not set, so no route opens")
    others = site.get("other_platform_hosts") or []
    if not isinstance(others, list) or not all(isinstance(h, str) and HOST.match(h) for h in others):
        raise Bad("the other platform hosts are not valid")
    for host in platform_hosts(site):
        if domain == host or domain.endswith("." + host):
            raise Bad("the applications domain %s is the platform's host %s or lies below it" % (domain, host))
    if not isinstance(site.get("host_prefix", ""), str) or not PREFIX.match(site.get("host_prefix", "")):
        raise Bad("the host prefix is not valid")
    certificate_files(site, "the web settings")
    exception_of(site)
    if site.get("other_organizations"):
        other_organizations_hold(site)
    if site.get("shared_site"):
        shared_site_holds(site)
    if site.get("shared_site") or site.get("own_host_application"):
        platform_has_the_prefix(site)
    return site


def host_of(app, site):
    """The one host an application answers at, or Bad with the reason."""
    named, platform = exception_of(site), site["platform_host"]
    if named and named["app"] == app:
        return platform
    entry = (site.get("sites") or {}).get(app)
    if entry:
        host = entry.get("host") if isinstance(entry, dict) else None
        if not isinstance(host, str) or not HOST.match(host):
            raise Bad("%s has no valid host in the web settings" % app)
    else:
        label = site.get("host_prefix", "") + app
        if len(label) > LABEL_LIMIT:
            raise Bad("%s would make a label of %d characters, and the limit is %d" % (app, len(label), LABEL_LIMIT))
        host = "%s.%s" % (label, site["apps_domain"])
    platforms = platform_hosts(site)
    if host in platforms or host in (site.get("reserved_hosts") or []):
        raise Bad("%s would answer at %s, which is reserved" % (app, host))
    if any(same_site(host, p) for p in platforms) and not site.get("shared_site"):
        raise Bad("%s shares the platform's site, and the web settings do not allow that" % host)
    return host


def platform_paths(named):
    out = ""
    for location, path in (("/api/", "/api/"), ("/auth/saml/", "/auth/saml/"), ("= /app/download.php", "/app/download.php")):
        out += "    location %s {\n%s    }\n" % (location, TO_PLATFORM.format(port=named["platform_port"], path=path))
    return out


def route_settings(row, name):
    """What the route file asks of the application's server, each checked: {name: value}, leaving out what it leaves out.
    Zero is no size here, because to nginx client_max_body_size 0 means no limit at all."""
    out = {}
    for key in ROUTE_FLAGS:
        if key in row:
            if not isinstance(row[key], bool):
                raise Bad("%s has a %s that is not true or false" % (name, key))
            out[key] = row[key]
    for key, most in ROUTE_NUMBERS.items():
        if key in row:
            value = row[key]
            if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= most:
                raise Bad("%s has a %s that is not a whole number from 1 to %d" % (name, key, most))
            out[key] = value
    return out


def to_application(port, settings):
    """The lines that carry a request to an application's server, with what its route asks."""
    out = TO_APPLICATION.format(port=port)
    if settings.get("streaming"):
        out += "        proxy_buffering off;\n        proxy_request_buffering off;\n        proxy_cache off;\n"
    if "upload_mb" in settings:
        out += "        client_max_body_size %dm;\n" % settings["upload_mb"]
    if "read_timeout_seconds" in settings:
        out += "        proxy_read_timeout %ds;\n        proxy_send_timeout %ds;\n" % (settings["read_timeout_seconds"], settings["read_timeout_seconds"])
    if settings.get("websockets"):
        out += '        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection "upgrade";\n'
    return out


def server_block(app, version, port, folder, host, certificate, key, named, redirect, settings=None):
    out = ""
    if redirect:
        out += "server {\n    listen 80;\n    server_name %s;\n    return 301 https://%s$request_uri;\n}\n\n" % (host, host)
    out += ("server {\n    listen 443 ssl;\n    server_name %s;\n    ssl_certificate %s;\n    ssl_certificate_key %s;\n"
            "    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_ciphers HIGH:!aNULL:!MD5;\n" % (host, certificate, key)) + PAGE_HEADERS
    if named:
        out += '    add_header Cross-Origin-Resource-Policy "same-origin" always;\n'
    if folder:
        out += "    root /opt/lablynx/apps/%s/%s/browser;\n    index index.html;\n    location / { disable_symlinks on; try_files $uri $uri/ =404; }\n" % (app, version)
    else:
        out += "    location / { return 404; }\n"
    if port is not None:
        hide = "        proxy_hide_header Cross-Origin-Resource-Policy;\n" if named else ""
        out += "    location %s {\n%s%s    }\n" % (named["server_path"] if named else "/api/", to_application(port, settings or {}), hide)
    if named:
        out += platform_paths(named)
    return out + "}\n"


def conf_for(row, name, site=None):
    """The nginx settings of one route file, or Bad. What comes from the route is its name, version, port and folder."""
    if not isinstance(row, dict):
        raise Bad("%s is not a route" % name)
    app, version, port, folder = row.get("app"), row.get("version"), row.get("port"), row.get("folder")
    if not isinstance(app, str) or not APP.match(app) or name != app + ".json":
        raise Bad("%s does not name its own application" % name)
    if not isinstance(version, str) or not VERSION.match(version):
        raise Bad("%s has no valid version" % name)
    if folder is not None and folder != "opt/lablynx/apps/%s/%s/browser" % (app, version):
        raise Bad("%s points outside its application" % name)
    if port is not None and (not isinstance(port, int) or isinstance(port, bool) or not PORT_LOW <= port <= PORT_HIGH):
        raise Bad("%s has no valid port" % name)
    if folder is None and port is None:
        raise Bad("%s serves nothing" % name)
    settings = route_settings(row, name)
    site = checked_site(read_site() if site is None else site)
    host = host_of(app, site)
    if re.search(r"\s", host):      # nginx would take the second word as a host of its own
        raise Bad("%s has whitespace in its host" % name)
    named = exception_of(site)
    named = named if named and named["app"] == app else None
    entry = None if named else (site.get("sites") or {}).get(app)
    certificate, key = certificate_files(entry or site, "%s's host" % app)
    return server_block(app, version, port, folder, host, certificate, key, named, redirect=bool(entry), settings=settings)


def read_route(path, name):
    """A route file's contents. This step is root and the Host's account writes that folder, so a planted symlink would
    have root read any file, and a planted pipe would hang the step. Anything but a plain file is refused."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise Bad("%s is not a plain file, and a symlink is not followed: %s" % (name, e.strerror))
    with os.fdopen(fd, encoding="utf-8") as fh:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Bad("%s is not a plain file" % name)
        return json.load(fh)


def build(routes, site=None):
    """No route files need no settings: closing the last application still has to work."""
    built, hosts = {}, {}
    names = [name for name in sorted(os.listdir(routes)) if name.endswith(".json")]
    if names:                       # settings first: a bad route must not hide settings that close everything
        site = checked_site(read_site() if site is None else site)
    for name in names:
        row = read_route(os.path.join(routes, name), name)
        built[name[:-len(".json")] + ".conf"] = conf_for(row, name, site=site)
        host = host_of(row["app"], site)
        if host in hosts:
            raise Bad("%s and %s would share the host %s" % (hosts[host], row["app"], host))
        hosts[host] = row["app"]
    return built


def empty(folder):
    for name in os.listdir(folder):
        os.unlink(os.path.join(folder, name))


def kept_when_closed(routes, site):
    """What stays when everything closes: the platform's own paths on its host, if an application shares that host, so
    closing an application does not take the platform off it. {} when the settings cannot say that much."""
    try:
        named = exception_of(site) if isinstance(site, dict) else None
        if not named or not os.path.exists(os.path.join(routes, named["app"] + ".json")) or not HOST.match(str(site.get("platform_host"))):
            return {}
        certificate, key = certificate_files(site, "the web settings")
    except Bad:
        return {}
    return {named["app"] + ".conf": server_block(named["app"], None, None, None, site["platform_host"], certificate, key, named, redirect=False)}


def conflicting_names(said):
    return set(re.findall(r'conflicting server name "([^"]+)"', said))


def names_in(built):
    """nginx only warns about a name two blocks want. On a name of ours that is a refusal: which block answers would
    depend on file order. One on somebody else's name is not this step's to judge."""
    return {host for text in built.values() for hosts in re.findall(r"server_name\s+([^;]+);", text) for host in hosts.split()}


def apply(built, output, test, reload_cmd):
    old = tempfile.mkdtemp(prefix="oap-web-apply-")
    for name in os.listdir(output):
        shutil.copy2(os.path.join(output, name), old)
    try:
        empty(output)
        for name, text in built.items():
            with open(os.path.join(output, name), "w", encoding="utf-8") as fh:
                fh.write(text)
        tested = subprocess.run(test, capture_output=True, text=True)
        if tested.returncode != 0:
            raise Bad("the web server refused these settings")
        conflict = conflicting_names(tested.stdout + tested.stderr) & names_in(built)
        if conflict:
            raise Bad("another site already answers at %s, and nginx would drop one of the two" % ", ".join(sorted(conflict)))
        if subprocess.run(reload_cmd, capture_output=True).returncode != 0:
            raise Bad("the web server would not reload")
    except (Bad, OSError):
        empty(output)
        for name in os.listdir(old):
            shutil.copy2(os.path.join(old, name), output)
        raise
    finally:
        shutil.rmtree(old, ignore_errors=True)


def main():
    try:
        apply(build(ROUTES), OUTPUT, [NGINX, "-t"], RELOAD)
    except Closed as e:
        print("%s. Closing every application." % e, file=sys.stderr)
        try:
            site = read_site()
        except Closed:
            site = None
        try:
            apply(kept_when_closed(ROUTES, site), OUTPUT, [NGINX, "-t"], RELOAD)
        except (Bad, OSError) as closing:
            print(str(closing), file=sys.stderr)
            return 1
        return CLOSED
    except (Bad, OSError, ValueError) as e:
        print(str(e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
