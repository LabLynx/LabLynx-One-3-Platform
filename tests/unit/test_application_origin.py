# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - one route of the Compatibility API is named, /app/download.php, which a platform keeps beside an application
"""An application never runs on the platform's own address.

A script served under the platform's origin can read the session's forged-request token and call any route as
whoever opens the page, and the application's server gets the session cookie as well. So each application has a
host of its own, the web server keeps every credential away from its server, the platform's session cookie stays
with the platform, and an application learns who is signed in from a one-use ticket. One named exception exists.

Written before the code, as its contract.

What these fix, for whoever builds it:

  The web step (deploy/oap-web-apply.py). conf_for(row, name, site=None) and build(routes, site=None). site is the
  root-owned settings file, SITE_FILE, read when site is None:
      apps_domain, host_prefix, platform_host, reserved_hosts, certificate, certificate_key;
      shared_site, own_publishers (key ids), publishers_file;
      sites: {app: {host, certificate, certificate_key}};
      own_host_application: {app, server_path, platform_port};
      platform_env: the platform's settings file, read for its cookie prefix on a shared site or beside the named application;
      other_organizations, lablynx_publisher: on a domain that also carries another organization's installation, set
      other_organizations, and own_publishers must be lablynx_publisher and no other. The web step and the Host both refuse.
  A route file's own host, certificate or exception mean nothing: those come from these settings alone.
  Two hosts are the same site when their last two labels match.

  The platform. Settings gain apps_domain (OAP_APPS_DOMAIN), apps_host_prefix (OAP_APPS_HOST_PREFIX),
  session_cookie_host_prefix (OAP_SESSION_COOKIE_HOST_PREFIX, off by default) and web_settings_file
  (OAP_WEB_SETTINGS_FILE). sessions.cookie_name(cfg) and saml.req_cookie_name(cfg) give the names in force, and
  sessions.cookie_path(cfg) gives the setting, else the root path, else /. The web settings file is read when a
  ticket is made and never comes from the database.

      GET  /api/v2/oap/addresses                    Site administrator. [{app, host, own_host}], read from that file.
      GET  /api/v2/oap/application-tickets/start    A person's session. app=, state=. 302 to
                                                    https://<host>/#ticket=...&state=... 403 with no approved
                                                    api:identity.read, or for an API key. Nobody signed in: 302 to sign-in.
      POST /api/v2/oap/application-tickets/redeem   The application's own key. {ticket, state}. 200 {userid, email,
                                                    firstname, lastname}. 403 for anything else, and a ticket is used up.
  oap.packages.tickets.LIFETIME_SECONDS is a ticket's life.

  The Host. host.json gains web_settings, a path under its root. Host.verify refuses when the shared-site rule fails,
  and refuses the exception's application when its seal's key is not on own_publishers.

Scratch database and scratch files only. Nothing here reaches a live installation.
"""
import ast
import atexit
import copy
import importlib.util
import inspect
import json
import os
import re
import shutil
import sys
import tempfile
import textwrap
import types
from urllib.parse import parse_qs, urlsplit

import pytest

from oap import settings as settings_mod
from oap.api.platform import additions
from oap.audit import report as audit_report
from oap.auth import apikeys, saml, sessions
from oap.records import field_names

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(HERE, "deploy", "oap-web-apply.py")
HOST_DIR = os.path.join(HERE, "host")
SAMPLE_PACKAGE = os.path.join(HOST_DIR, "sample", "sample-app.oappkg")
SAMPLE_PUBLISHER = os.path.join(HOST_DIR, "sample", "sample-publisher.json")

if not os.path.exists(SCRIPT):
    pytest.skip("a published copy: the deploy folder is not part of it", allow_module_level=True)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HOST_DIR)

from oap_host import package as host_package  # noqa: E402
from oap_host.host import Host  # noqa: E402
from oap_host.package import Refused  # noqa: E402
from test_packages_api import HOST_KEYS, _concrete, package, ready, report, upload, wanted_row  # noqa: E402

SPEC = importlib.util.spec_from_file_location("oap_web_apply_origin", SCRIPT)
W = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(W)

PORT = 18200
PLATFORM_PORT = 8711
PLATFORM_HOST = "demo-platform.example.test"
HOSTNAME = "demo-sample-app.example.test"
APP_ORIGIN = "https://" + HOSTNAME
OWN_KEY, FOREIGN_KEY = "a1" * 8, "b2" * 8
GOOD = {"app": "sample-app", "version": "1.0.0", "unit": "oap-app@%s--1.0.0.service" % "sample-app", "path": "/", "port": PORT,
        "folder": "opt/lablynx/apps/sample-app/1.0.0/browser"}

FILES = tempfile.mkdtemp(prefix="oap-origin-test-")
atexit.register(shutil.rmtree, FILES, ignore_errors=True)


def scratch_file(name, text=""):
    path = os.path.join(FILES, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


def publishers_file(name, *key_ids):
    return scratch_file(name, json.dumps({"publishers": [{"name": k, "key_id": k, "public_key": "AAAA"} for k in key_ids]}))


PLATFORM_ENV = scratch_file("platform.env", "OAP_SESSION_COOKIE_HOST_PREFIX=1\n")
CLEAN = publishers_file("clean.json", OWN_KEY)
FOREIGN = publishers_file("foreign.json", OWN_KEY, FOREIGN_KEY)
CERT, KEY = scratch_file("wild.pem"), scratch_file("wild.key")
BRAND_CERT, BRAND_KEY = scratch_file("brand.pem"), scratch_file("brand.key")
SITE = {"apps_domain": "example.test", "host_prefix": "demo-", "platform_host": PLATFORM_HOST,
        "reserved_hosts": [PLATFORM_HOST, "demo-studio.example.test"], "certificate": CERT, "certificate_key": KEY,
        "shared_site": True, "own_publishers": [OWN_KEY], "publishers_file": CLEAN, "platform_env": PLATFORM_ENV, "sites": {}}
APART = dict(SITE, apps_domain="other-example.test", reserved_hosts=[], shared_site=False, own_publishers=[])
BRAND = "www.labbrand.test"
BRANDED = dict(SITE, sites={"sample-app": {"host": BRAND, "certificate": BRAND_CERT, "certificate_key": BRAND_KEY}})
EXCEPTION = dict(SITE, own_host_application={"app": "sample-app", "server_path": "/app-api/", "platform_port": PLATFORM_PORT})


def generated(row=GOOD, site=SITE):
    """The web server's settings for a route. Called the old way while the step takes no site settings, so what
    fails is the text it writes and not the call."""
    if "site" in inspect.signature(W.conf_for).parameters:
        return W.conf_for(row, row["app"] + ".json", site=site)
    return W.conf_for(row, row["app"] + ".json")


def built(routes, site):
    if "site" in inspect.signature(W.build).parameters:
        return W.build(routes, site=site)
    return W.build(routes)


def named(app):
    return dict(GOOD, app=app, unit="oap-app@%s--1.0.0.service" % app, folder="opt/lablynx/apps/%s/1.0.0/browser" % app)


def block_at(text, path):
    found = re.search(r"location\s+(?:\^~\s+|=\s+)?%s\s*\{([^}]*)\}" % re.escape(path), text)
    assert found, "no location at %s:\n%s" % (path, text)
    return found.group(1)


def server_name_of(text):
    return re.findall(r"server_name\s+([^;]+);", text)


def covers(cookie_path, request_path):
    """Does a browser send a cookie of this path with this request? RFC 6265's path-match rule."""
    if request_path == cookie_path:
        return True
    return request_path.startswith(cookie_path) and (cookie_path.endswith("/") or request_path[len(cookie_path)] == "/")


def cookie_name(cfg):
    return getattr(sessions, "cookie_name", lambda _c: sessions.COOKIE)(cfg)


# ------------------------------------------------------------------------------------------- the host

def test_an_application_is_a_server_of_its_own():
    text = generated()
    assert re.match(r"\s*server\s*\{", text), "the route is a block inside someone else's site:\n" + text
    assert HOSTNAME in server_name_of(text)


def test_no_prefix_means_the_bare_name():
    assert "sample-app.other-example.test" in server_name_of(generated(site=dict(APART, host_prefix="")))


def test_no_location_keeps_the_old_prefix():
    assert not re.search(r"location[^{]*/apps/", generated())


def test_the_browser_files_and_the_server_answer_at_the_root_of_that_host():
    text = generated()
    assert "/" + GOOD["folder"] in text
    assert block_at(text, "/") is not None and block_at(text, "/api/") is not None


def test_an_application_with_browser_files_alone_has_its_own_host_too():
    text = generated(dict(GOOD, port=None))
    assert HOSTNAME in server_name_of(text) and "proxy_pass" not in text


def test_with_no_settings_no_route_opens(monkeypatch):
    monkeypatch.setattr(W, "SITE_FILE", "/nonexistent/oap-web.json", raising=False)
    with pytest.raises(W.Bad):
        generated(site=None)


@pytest.mark.parametrize("change", [
    {"apps_domain": ""},
    {"apps_domain": PLATFORM_HOST},                         # the platform's own host
    {"apps_domain": "apps." + PLATFORM_HOST},               # below it: a script there can set a cookie for its parent
    {"apps_domain": "example.test; }"},                     # the settings file is held to the same strict shape
    {"certificate": ""},
    {"certificate": "/etc/ssl/a.pem; include /etc/passwd"}])
def test_settings_that_cannot_hold_an_application_are_refused(change):
    with pytest.raises(W.Bad):
        generated(site=dict(SITE, **change))


@pytest.mark.parametrize("app", ["platform", "studio"])
def test_a_name_that_makes_a_reserved_host_is_refused_with_the_reason(app):
    with pytest.raises(W.Bad, match="demo-%s.example.test" % app):
        generated(named(app))


def test_the_longest_legal_name_opens():
    text = generated(named("a" * 58))
    assert "demo-%s.example.test" % ("a" * 58) in server_name_of(text)


def test_a_name_that_makes_a_label_over_63_is_refused():
    with pytest.raises(W.Bad):
        generated(named("a" * 59))


def test_with_no_prefix_the_limit_is_the_name_itself():
    bare = dict(APART, host_prefix="")
    assert "a" * 63 + ".other-example.test" in server_name_of(generated(named("a" * 63), bare))
    with pytest.raises(W.Bad):
        generated(named("a" * 64), bare)


def test_the_host_does_not_ask_for_the_old_prefix(tmp_path):
    written = {}
    stand_in = types.SimpleNamespace(
        route_file=lambda app: str(tmp_path / (app + ".json")), save=lambda: None, state={"ports": {"sample-app--1.0.0": PORT}},
        unit=Host.unit.__get__(types.SimpleNamespace(instance=Host.instance, state={"runtimes": {}})), instance=Host.instance, has_server=lambda m: True,
        put_route=lambda path, text: written.update(json.loads(text)), run=lambda name: types.SimpleNamespace(returncode=0))
    Host.open_route(stand_in, {}, "sample-app", "1.0.0", {"files": {"browser/index.html": "x", "server/app.py": "x"}})
    assert written["path"] == "/", written


# --------------------------------------------------------------------------- a shared site, and own code

def test_a_shared_site_opens_when_the_rule_holds():
    assert HOSTNAME in server_name_of(generated())


def test_a_shared_site_is_refused_without_the_setting():
    with pytest.raises(W.Bad):
        generated(site=dict(SITE, shared_site=False))


def test_two_hosts_with_the_same_last_two_labels_count_as_one_site():
    """There is no public-suffix list, so this errs toward refusing."""
    with pytest.raises(W.Bad):
        generated(site=dict(APART, apps_domain="other.co.uk", platform_host="platform.co.uk"))


def test_another_site_needs_no_shared_setting():
    assert "demo-sample-app.other-example.test" in server_name_of(generated(site=APART))


@pytest.mark.parametrize("change", [{"publishers_file": FOREIGN}, {"own_publishers": []}, {"publishers_file": "/nonexistent/publishers.json"}])
def test_a_publisher_off_the_list_closes_the_shared_site(change):
    with pytest.raises(W.Bad):
        generated(site=dict(SITE, **change))


def a_host(tmp_path, web, publisher_entries):
    (tmp_path / "etc/oap-host").mkdir(parents=True)
    (tmp_path / "etc/oap-host/publishers.json").write_text(json.dumps({"publishers": publisher_entries}))
    (tmp_path / "web.json").write_text(json.dumps(web))
    (tmp_path / "etc/oap-host/host.json").write_text(json.dumps({"publishers_file": "etc/oap-host/publishers.json", "web_settings": "web.json"}))
    return Host(str(tmp_path))


def sample_key():
    with open(SAMPLE_PUBLISHER, encoding="utf-8") as fh:
        return json.load(fh)


def foreign_publisher(tmp_path):
    return host_package.keygen("Someone Else", str(tmp_path / "foreign.private"), str(tmp_path / "foreign.public"))


def test_the_host_installs_nothing_on_a_shared_site_with_a_foreign_key_on_file(tmp_path):
    own = sample_key()
    h = a_host(tmp_path, {"shared_site": True, "own_publishers": [own["key_id"]]}, [own, foreign_publisher(tmp_path)])
    with pytest.raises(Refused):
        h.verify(SAMPLE_PACKAGE)


def test_the_host_installs_on_a_shared_site_with_a_clean_list(tmp_path):
    own = sample_key()
    h = a_host(tmp_path, {"shared_site": True, "own_publishers": [own["key_id"]]}, [own])
    assert h.verify(SAMPLE_PACKAGE)["name"] == "sample-app"


def test_off_a_shared_site_the_host_does_not_judge_the_list(tmp_path):
    own = sample_key()
    h = a_host(tmp_path, {"shared_site": False, "own_publishers": []}, [own, foreign_publisher(tmp_path)])
    assert h.verify(SAMPLE_PACKAGE)["name"] == "sample-app"


# --------------------------------------------------------------------------- what the proxy keeps from it

@pytest.mark.parametrize("line", [r'proxy_set_header\s+Cookie\s+""', r'proxy_set_header\s+Authorization\s+""'])
def test_credentials_stop_at_the_proxy_on_the_way_in(line):
    assert re.search(line, block_at(generated(), "/api/")), "the application's server receives this header"


def test_the_application_cannot_set_a_cookie_on_the_way_out():
    assert re.search(r"proxy_hide_header\s+Set-Cookie", block_at(generated(), "/api/"))


def test_the_application_cannot_loosen_the_pages_policy():
    assert re.search(r"proxy_hide_header\s+Content-Security-Policy", block_at(generated(), "/api/"))


def test_the_proxy_goes_only_to_the_applications_own_port():
    assert re.findall(r"proxy_pass\s+http://127\.0\.0\.1:(\d+)/", generated()) == [str(PORT)]


@pytest.mark.parametrize("port", [8710, 8711, 8902])
def test_a_route_cannot_point_at_the_platform(port):
    with pytest.raises(W.Bad):
        generated(dict(GOOD, port=port))


def test_the_platforms_session_route_has_no_way_in_on_the_applications_host():
    text = generated()
    locations = re.findall(r"location\s+[^{]*\{", text)
    assert block_at(text, "/api/") and not any("oap" in x or "/api/v2" in x for x in locations)
    assert PLATFORM_HOST not in text


def test_the_page_runs_under_a_policy_the_web_server_sets():
    text = generated()
    policy = re.search(r'add_header\s+Content-Security-Policy\s+"([^"]*)"\s+always', text)
    assert policy, "the page runs under no policy"
    assert "default-src 'self'" in policy.group(1) and "frame-ancestors 'none'" in policy.group(1)
    assert "unsafe-inline" not in policy.group(1) and "connect-src" not in policy.group(1)


def test_a_ticket_in_the_address_is_not_handed_on():
    assert re.search(r'add_header\s+Referrer-Policy\s+"no-referrer"\s+always', generated())


# ------------------------------------------------------------------------------------- a domain of its own

def test_a_domain_of_its_own_comes_from_the_settings_with_its_certificate():
    text = generated(site=BRANDED)
    assert BRAND in server_name_of(text) and HOSTNAME not in server_name_of(text)
    assert "ssl_certificate %s;" % BRAND_CERT in text and "ssl_certificate_key %s;" % BRAND_KEY in text


def test_a_route_file_claims_nothing():
    text = generated(dict(GOOD, host="www.stolen.test", certificate="/tmp/evil.pem", certificate_key="/tmp/evil.key",
                          own_host=True, server_path="/app-api/"))
    assert set(server_name_of(text)) == {HOSTNAME}
    assert "stolen" not in text and "evil" not in text and "/app-api/" not in text
    assert "ssl_certificate %s;" % CERT in text


def test_port_80_goes_to_https_on_a_domain_of_its_own():
    text = generated(site=BRANDED)
    assert re.search(r"listen\s+80;", text) and re.search(r"return\s+30[18]\s+https://", text)


def test_its_strict_transport_header_stays_on_that_host():
    text = generated(site=BRANDED)
    assert "Strict-Transport-Security" in text and "includeSubDomains" not in text


@pytest.mark.parametrize("host", [PLATFORM_HOST, "demo-studio.example.test"])
def test_a_domain_that_is_the_platforms_or_reserved_is_refused(host):
    with pytest.raises(W.Bad):
        generated(site=dict(BRANDED, sites={"sample-app": {"host": host, "certificate": BRAND_CERT, "certificate_key": BRAND_KEY}}))


@pytest.mark.parametrize("key", ["certificate", "certificate_key"])
def test_a_missing_certificate_file_is_refused_with_the_reason(key):
    entry = dict(BRANDED["sites"]["sample-app"], **{key: "/nonexistent/brand.pem"})
    with pytest.raises(W.Bad, match="/nonexistent/brand.pem"):
        generated(site=dict(BRANDED, sites={"sample-app": entry}))


def test_one_host_is_never_given_to_two_applications(tmp_path):
    routes = tmp_path / "routes"
    routes.mkdir()
    for app in ("sample-app", "second-app"):
        (routes / (app + ".json")).write_text(json.dumps(named(app)))
    entry = BRANDED["sites"]["sample-app"]
    with pytest.raises(W.Bad, match=re.escape(BRAND)):
        built(str(routes), dict(BRANDED, sites={"sample-app": entry, "second-app": entry}))


# ---------------------------------------------------------------------------- the one named exception

def test_with_no_exception_named_the_platforms_host_is_refused():
    with pytest.raises(W.Bad):
        generated(site=dict(SITE, sites={"sample-app": {"host": PLATFORM_HOST, "certificate": BRAND_CERT, "certificate_key": BRAND_KEY}}))


def test_the_named_application_answers_at_the_platforms_host():
    text = generated(site=EXCEPTION)
    assert PLATFORM_HOST in server_name_of(text)
    assert "/" + GOOD["folder"] in text
    assert "proxy_pass http://127.0.0.1:%d/" % PORT in block_at(text, "/app-api/")


@pytest.mark.parametrize("path", ["/api/", "/auth/saml/", "/app/download.php"])
def test_the_platform_keeps_its_own_paths_beside_it(path):
    assert "127.0.0.1:%d" % PLATFORM_PORT in block_at(generated(site=EXCEPTION), path)


def test_its_server_gets_no_credential_and_sets_no_cookie():
    block = block_at(generated(site=EXCEPTION), "/app-api/")
    assert re.search(r'proxy_set_header\s+Cookie\s+""', block) and re.search(r'proxy_set_header\s+Authorization\s+""', block)
    assert re.search(r"proxy_hide_header\s+Set-Cookie", block)


def test_the_platforms_paths_keep_the_session_there():
    assert "Cookie" not in block_at(generated(site=EXCEPTION), "/api/")


def test_a_second_application_is_not_let_in():
    text = generated(named("second-app"), EXCEPTION)
    assert set(server_name_of(text)) == {"demo-second-app.example.test"}
    site = dict(EXCEPTION, sites={"second-app": {"host": PLATFORM_HOST, "certificate": BRAND_CERT, "certificate_key": BRAND_KEY}})
    with pytest.raises(W.Bad):
        generated(named("second-app"), site)


@pytest.mark.parametrize("path", ["/api/", "/auth/saml/", "/", "app-api", "/app-api/; }"])
def test_its_server_path_cannot_take_the_platforms(path):
    site = dict(EXCEPTION, own_host_application=dict(EXCEPTION["own_host_application"], server_path=path))
    with pytest.raises(W.Bad):
        generated(site=site)


def test_the_exception_needs_a_publisher_on_the_list(tmp_path):
    own = sample_key()
    other = foreign_publisher(tmp_path)
    web = {"own_host_application": {"app": "sample-app"}, "own_publishers": [other["key_id"]]}
    with pytest.raises(Refused):
        a_host(tmp_path, web, [own, other]).verify(SAMPLE_PACKAGE)


def test_the_exception_opens_for_a_publisher_on_the_list(tmp_path):
    own = sample_key()
    web = {"own_host_application": {"app": "sample-app"}, "own_publishers": [own["key_id"]]}
    assert a_host(tmp_path, web, [own]).verify(SAMPLE_PACKAGE)["name"] == "sample-app"


# ------------------------------------------------------------------------------------- the session cookie

@pytest.mark.parametrize("request_path", ["/apps/sample-app/", "/apps/sample-app/api/count"])
def test_the_default_cookie_path_stays_on_a_platform_under_a_path(request_path):
    assert not covers(sessions.cookie_path(settings_mod.Settings(root_path="/oap")), request_path)


@pytest.mark.parametrize("request_path", ["/oap/api/v2/oap/session", "/oap/admin/", "/oap/auth/saml/sls"])
def test_the_default_cookie_path_still_covers_the_platform(request_path):
    assert covers(sessions.cookie_path(settings_mod.Settings(root_path="/oap")), request_path)


def test_a_platform_with_a_host_to_itself_has_the_root_path():
    assert sessions.cookie_path(settings_mod.Settings(root_path="")) == "/"


def test_an_install_that_names_the_site_root_keeps_it(tmp_path):
    """The read-only copy names / so LabLynx.One's backend on that site still sees the person."""
    env = tmp_path / "oap.env"
    env.write_text("OAP_SESSION_COOKIE_PATH=/\nOAP_ROOT_PATH=/oap\n")
    assert sessions.cookie_path(settings_mod.load(env_file=str(env))) == "/"


def test_the_domain_and_the_prefix_are_settings(tmp_path):
    env = tmp_path / "oap.env"
    web = tmp_path / "web.json"
    web.write_text(json.dumps({"apps_domain": "example.test", "host_prefix": "demo-", "platform_host": "lab.example.test"}))
    env.write_text("OAP_BASE_URL=https://lab.example.test\nOAP_APPS_DOMAIN=example.test\nOAP_APPS_HOST_PREFIX=demo-\nOAP_WEB_SETTINGS_FILE=%s\n" % web)
    got = settings_mod.load(env_file=str(env))
    assert getattr(got, "apps_domain", None) == "example.test" and getattr(got, "apps_host_prefix", None) == "demo-"
    assert getattr(got, "web_settings_file", None) == str(web) and got.extra == {}


def prefixed_env(tmp_path, text):
    env = tmp_path / "oap.env"
    env.write_text("OAP_SESSION_COOKIE_HOST_PREFIX=1\n" + text)
    return str(env)


def test_the_prefix_gives_both_cookies_their_names(tmp_path):
    got = settings_mod.load(env_file=prefixed_env(tmp_path, "OAP_BASE_URL=https://demo-platform.example.test\n"))
    assert sessions.cookie_name(got) == "__Host-oap_session" and saml.req_cookie_name(got) == "__Host-" + saml.REQ_COOKIE
    assert sessions.cookie_path(got) == "/"


def test_with_no_prefix_a_shared_host_keeps_the_plain_names():
    got = settings_mod.Settings()
    assert sessions.cookie_name(got) == "oap_session" and saml.req_cookie_name(got) == saml.REQ_COOKIE


@pytest.mark.parametrize("text", [
    "OAP_BASE_URL=https://x.example.test\nOAP_SESSION_COOKIE_PATH=/oap\n",      # a browser would drop it, with no error
    "OAP_BASE_URL=https://x.example.test\nOAP_ROOT_PATH=/oap\n",
    "OAP_BASE_URL=http://x.example.test\n"])
def test_the_platform_will_not_start_with_a_cookie_a_browser_would_drop(tmp_path, text):
    with pytest.raises(ValueError):
        settings_mod.load(env_file=prefixed_env(tmp_path, text))


def test_a_shared_site_needs_the_prefix_to_start(tmp_path):
    web = tmp_path / "web.json"
    web.write_text(json.dumps({"shared_site": True}))
    env = tmp_path / "oap.env"
    env.write_text("OAP_BASE_URL=https://x.example.test\nOAP_WEB_SETTINGS_FILE=%s\n" % web)
    with pytest.raises(ValueError):
        settings_mod.load(env_file=str(env))


def session_of(pool, cfg, world, who="sys"):
    pepper = apikeys.read_pepper(cfg.api_key_pepper_file)
    with pool.tx() as tx:
        cookie = sessions.create(tx, pepper, world.users[who], world.teams["C" if who == "sys" else "A"])
    return cookie, sessions.csrf_token_for(pepper, cookie)


def carrying(cfg, cookie, **more):
    return dict({"Cookie": "%s=%s" % (cookie_name(cfg), cookie)}, **more)


@pytest.fixture(scope="module")
def on_a_host_of_its_own(cfg, world):
    """The same platform set up the way an install at a host of its own is."""
    from fastapi.testclient import TestClient
    from oap.main import create_app
    own = copy.copy(cfg)
    own.base_url, own.session_cookie_host_prefix = "https://testserver", True
    with TestClient(create_app(own), base_url="https://testserver") as c:
        yield c


def test_at_a_host_of_its_own_the_prefixed_name_is_the_session(on_a_host_of_its_own, cfg, pool, world):
    cookie, _token = session_of(pool, cfg, world)
    r = on_a_host_of_its_own.get("/api/v2/oap/session", headers={"Cookie": "__Host-oap_session=" + cookie})
    assert r.status_code == 200, r.text


def test_at_a_host_of_its_own_a_plain_name_is_refused(on_a_host_of_its_own, cfg, pool, world):
    cookie, _token = session_of(pool, cfg, world)
    r = on_a_host_of_its_own.get("/api/v2/oap/session", headers={"Cookie": "oap_session=" + cookie})
    assert r.status_code == 401, r.text


def test_on_a_shared_host_the_plain_name_still_works(client, cfg, pool, world):
    cookie, _token = session_of(pool, cfg, world)
    assert client.get("/api/v2/oap/session", headers=carrying(cfg, cookie)).status_code == 200


# ----------------------------------------------------------------------- a write comes from the exact address

KEYS = "/api/v2/oap/application-keys"


def key_count(pool):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT count(*) FROM oap.api_keys")


def write_from(client, cfg, cookie, token, app, **headers):
    return client.post(KEYS, json={"app": app, "scope": "site", "name": "x"}, headers=carrying(cfg, cookie, **dict({"X-CSRF-Token": token}, **headers)))


@pytest.mark.parametrize("name, headers", [
    pytest.param("cross", {"Sec-Fetch-Site": "cross-site"}),
    pytest.param("same", {"Sec-Fetch-Site": "same-site"}),
    pytest.param("origin", {"Origin": APP_ORIGIN}),
    pytest.param("null", {"Origin": "null"}),
    pytest.param("near", {"Origin": "http://testserver.example.test"}),
    pytest.param("both", {"Origin": APP_ORIGIN, "Sec-Fetch-Site": "same-site"})])
def test_a_write_from_anywhere_else_is_refused_and_changes_nothing(client, cfg, pool, world, name, headers):
    cookie, token = session_of(pool, cfg, world)
    before = key_count(pool)
    r = write_from(client, cfg, cookie, token, "refused-" + name, **headers)
    assert r.status_code == 403, r.text
    assert key_count(pool) == before


def test_the_same_write_from_the_exact_origin_is_accepted(client, cfg, pool, world):
    cookie, token = session_of(pool, cfg, world)
    r = write_from(client, cfg, cookie, token, "from-the-exact-origin", Origin=cfg.base_url, **{"Sec-Fetch-Site": "same-origin"})
    assert r.status_code == 201, r.text


def test_an_api_key_writes_with_neither_header(client, world):
    r = client.post(KEYS, json={"app": "with-a-key", "scope": "site", "name": "x"}, headers=world.h("sys"))
    assert r.status_code == 201, r.text


ROUTE_FLOOR = 150        # a walk that sees fewer has stopped at the included routers and proves nothing


def every_route(routes):
    """Every route the application answers. Its table holds included routers, and their routes sit inside them."""
    for r in routes:
        inner = getattr(r, "original_router", None)
        if inner is not None:
            yield from every_route(inner.routes)
        else:
            yield r


def walked(client):
    found = list(every_route(client.app.routes))
    assert len(found) > ROUTE_FLOOR, "the walk saw %d routes" % len(found)
    return found


def api_routes(client):
    return [r for r in walked(client) if getattr(r, "methods", None) and getattr(r, "endpoint", None)]


def test_no_route_gives_any_origin_a_cross_origin_permission(client, cfg, pool, world):
    cookie, _token = session_of(pool, cfg, world)
    bad = []
    for route in api_routes(client):
        path = _concrete(route.path)
        answers = [client.options(path, headers={"Origin": APP_ORIGIN, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "x-csrf-token"})]
        if "GET" in route.methods:
            answers.append(client.get(path, headers=carrying(cfg, cookie, Origin=APP_ORIGIN), follow_redirects=False))
        bad += [(path, k) for r in answers for k in r.headers if k.lower().startswith("access-control-")]
    assert bad == []


def test_a_get_that_changes_data_is_only_single_logout(client):
    """From each GET handler's own source: a handler that opens a writing transaction is named here. A handler that
    hands the work to a service in a reading one is not seen, so this is a floor and not a proof."""
    gets = [r for r in api_routes(client) if "GET" in r.methods]
    assert len(gets) > 50, "the walk saw %d GET routes" % len(gets)
    writing = {r.path for r in gets if re.search(r"\.tx\(\s*\)", inspect.getsource(r.endpoint))}
    # A few reads open a writing transaction for one thing only: the audit entry that records the read itself (the audit
    # log's searches and exports, H-03; the field names report, D.2935), saved before anything is sent. That is proved
    # below, not taken on trust: each may call only its named recording function inside the transaction, and that
    # function's module writes nothing but audit entries.
    assert writing <= {"/auth/saml/sls"} | set(READS_THAT_RECORD_THEMSELVES), sorted(writing)
    by_path = {r.path: r for r in gets}
    for path, (allowed, module) in READS_THAT_RECORD_THEMSELVES.items():
        assert path in by_path, "%s is not served as a GET" % path
        assert writing_block_problems(inspect.getsource(by_path[path].endpoint), allowed) == [], path
        assert report_module_problems(inspect.getsource(module)) == [], module.__name__


# The reads that may open a writing transaction, the one call each may make inside it, and the module that call lives
# in, which must write nothing but audit entries. The audit log's two reads record each search and export (H-03,
# release row 5.10c); the report of field names across every team records each run (D.2935, release step 5.3).
READS_THAT_RECORD_THEMSELVES = {
    "/api/v2/oap/audit": ({"audit_report.record_list_search"}, audit_report),
    "/api/v2/oap/audit/access-report": ({"audit_report.access_report"}, audit_report),
    "/api/v2/oap/{kind:ownkind}/field-names": ({"field_names.read"}, field_names),
}
# Calls allowed inside that call's arguments: reading the request's query, naming the kind of record and counting, nothing else.
ARGUMENT_CALLS = {"query_dict", "K.own", "len"}
# SQL that changes data or structure. A string of the module that holds one of these words fails the check.
CHANGING_SQL = re.compile(r"\b(INSERT|UPDATE|DELETE|MERGE|TRUNCATE|COPY|CREATE|ALTER|DROP|GRANT|REVOKE|CALL|DO)\b")


def _dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        inner = _dotted(node.value)
        return inner + "." + node.attr if inner else None
    return None


def writing_block_problems(source, allowed):
    """Each writing transaction (`with <pool>.tx() as tx:`, tx() with no arguments) in a handler's source must hold
    exactly one statement: a call to one of `allowed`, whose arguments call nothing but ARGUMENT_CALLS. A writing
    transaction opened any other way is a problem too. Returns the problems, empty when there are none."""
    tree = ast.parse(textwrap.dedent(source))
    problems, blocks = [], 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.With):
            continue
        for item in node.items:
            call = item.context_expr
            if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == "tx"
                    and not call.args and not call.keywords):
                continue
            blocks += 1
            if len(node.body) != 1:
                problems.append("a writing transaction holds %d statements" % len(node.body))
                continue
            st = node.body[0]
            inner = st.value if isinstance(st, (ast.Expr, ast.Assign, ast.Return)) else None
            if not (isinstance(inner, ast.Call) and _dotted(inner.func) in allowed):
                problems.append("not an allowed call: " + ast.unparse(st))
                continue
            for arg in list(inner.args) + [k.value for k in inner.keywords]:
                for sub in ast.walk(arg):
                    if isinstance(sub, ast.Call) and _dotted(sub.func) not in ARGUMENT_CALLS:
                        problems.append("a call inside the arguments: " + ast.unparse(sub))
    if blocks != len(re.findall(r"\.tx\(\s*\)", source)):
        problems.append("a writing transaction opened outside a with block")
    return problems


def report_module_problems(source):
    """A recording read's module writes nothing but audit entries: its transaction is used only to read (tx.all), handed
    only to its own functions and to audit.write, and none of its strings holds SQL that changes data. Docstrings
    are prose and are not read as SQL."""
    tree = ast.parse(source)
    local = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}
    docstrings = set()
    for n in [tree] + [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.ClassDef))]:
        if n.body and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant):
            docstrings.add(id(n.body[0].value))
    problems = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
            if CHANGING_SQL.search(node.value):
                problems.append("a string with SQL that changes data: %r" % node.value[:60])
        if not isinstance(node, ast.Call):
            continue
        name = _dotted(node.func) or ""
        if name.startswith("tx.") and name != "tx.all":
            problems.append("the transaction is used for more than reading: " + name)
        hands_tx = any(isinstance(a, ast.Name) and a.id == "tx" for a in list(node.args) + [k.value for k in node.keywords])
        if hands_tx and name not in local and name != "audit.write":
            problems.append("the transaction is handed to " + name)
    return problems


def test_the_recording_reads_check_refuses_a_planted_write():
    """Bites for the check above: each planted fault is one the check must name."""
    endpoint = inspect.getsource(additions.audit_access_report)
    allowed = READS_THAT_RECORD_THEMSELVES["/api/v2/oap/audit/access-report"][0]
    assert writing_block_problems(endpoint, allowed) == []
    call = "how, answer = audit_report.access_report("
    assert call in endpoint
    indent = re.search(r"\n( *)" + re.escape(call), endpoint).group(1)
    planted = endpoint.replace(call, "tx.all(\"UPDATE oap.users SET firstname = 'x'\")\n" + indent + call)
    assert writing_block_problems(planted, allowed) != []                       # a second statement in the transaction
    assert writing_block_problems(endpoint.replace("audit_report.access_report(", "audit_report.other("), allowed) != []
    assert writing_block_problems(endpoint.replace("query_dict(request)", "touch(request)"), allowed) != []
    assert writing_block_problems(endpoint.replace("with c.pool.tx() as tx:", "tx = c.pool.tx()\n" + indent[:-4] + "with tx:"), allowed) != []
    module = inspect.getsource(audit_report)
    assert report_module_problems(module) == []
    assert report_module_problems(module + "\n\ndef f(tx):\n    tx.run('SELECT 1')\n") != []          # not a read
    assert report_module_problems(module + "\n\ndef f(tx):\n    tx.all('DELETE FROM oap.users')\n") != []
    assert report_module_problems(module + "\n\ndef f(tx):\n    other.save(tx)\n") != []              # handed elsewhere


def test_no_websocket_route_exists_to_skip_the_origin_check(client):
    """A websocket has no CORS. If one is added it checks Origin as a write does, and this test is where to prove it."""
    assert [r.path for r in walked(client) if type(r).__name__ in ("WebSocketRoute", "APIWebSocketRoute")] == []


# --------------------------------------------------------------------------------------------- the ticket

START = "/api/v2/oap/application-tickets/start"
REDEEM = "/api/v2/oap/application-tickets/redeem"
ADDRESSES = "/api/v2/oap/addresses"
IDENTITY = ("api:identity.read",)


@pytest.fixture(scope="module")
def host_key(client, world):
    r = client.post(HOST_KEYS, json={"name": "the check's Host"}, headers=world.h("sys"))
    assert r.status_code == 201, r.text
    return r.json()["key"]


@pytest.fixture(scope="module")
def web(cfg, tmp_path_factory):
    """The server's web settings. Written once: the tests change nothing in it and nothing reaches it from an API."""
    path = tmp_path_factory.mktemp("web") / "oap-web.json"
    sites = {"branded-app": {"host": BRAND, "certificate": BRAND_CERT, "certificate_key": BRAND_KEY}}
    path.write_text(json.dumps(dict(EXCEPTION, sites=sites, own_host_application=dict(EXCEPTION["own_host_application"], app="own-host-app"))))
    cfg.web_settings_file = str(path)
    return path


@pytest.fixture(scope="module")
def apps(client, world, host_key, web):
    made = {}
    for app, permissions in (("ticket-app", IDENTITY), ("other-app", IDENTITY), ("branded-app", IDENTITY), ("no-identity-app", ("api:entries.read",))):
        pkg = ready(client, world, app, permissions=permissions)
        made[app] = {"pkg": pkg, "key": wanted_row(client, {"Authorization": host_key}, app)["app_key"]}
    return made


def asked(client, cfg, cookie, app="ticket-app", state="a-state", **more):
    return client.get(START, params=dict({"app": app, "state": state}, **more), headers=carrying(cfg, cookie), follow_redirects=False)


def ticket_from(r):
    assert r.status_code == 302, r.text
    parts = urlsplit(r.headers["location"])
    assert parts.query == "", "a ticket in the query string lands in a log"
    fragment = parse_qs(parts.fragment)
    return parts, fragment["ticket"][0], fragment["state"][0]


def redeem(client, key, ticket, state="a-state"):
    return client.post(REDEEM, json={"ticket": ticket, "state": state}, headers={"Authorization": key})


def test_a_ticket_goes_back_to_the_applications_own_host(client, cfg, pool, world, apps):
    cookie, _token = session_of(pool, cfg, world, "alice")
    parts, _ticket, state = ticket_from(asked(client, cfg, cookie))
    assert (parts.scheme, parts.netloc) == ("https", "demo-ticket-app.example.test") and state == "a-state"


def test_a_ticket_goes_back_to_a_domain_of_the_applications_own(client, cfg, pool, world, apps):
    cookie, _token = session_of(pool, cfg, world, "alice")
    parts, _ticket, _state = ticket_from(asked(client, cfg, cookie, app="branded-app"))
    assert parts.netloc == BRAND


@pytest.mark.parametrize("param", ["return", "return_to", "redirect_uri", "next", "host", "url", "origin"])
def test_a_return_address_in_the_request_is_ignored(client, cfg, pool, world, apps, param):
    cookie, _token = session_of(pool, cfg, world, "alice")
    r = asked(client, cfg, cookie, **{param: "https://evil.example.net/"})
    assert ticket_from(r)[0].netloc == "demo-ticket-app.example.test"
    assert "evil" not in r.headers["location"]


def test_nobody_signed_in_goes_to_sign_in_and_gets_no_ticket(client, apps):
    r = client.get(START, params={"app": "ticket-app", "state": "x"}, follow_redirects=False)
    assert r.status_code == 302 and "/auth/saml/login" in r.headers["location"] and "ticket=" not in r.headers["location"]


def test_an_application_with_no_approved_permission_gets_no_ticket(client, cfg, pool, world, apps):
    cookie, _token = session_of(pool, cfg, world, "alice")
    r = asked(client, cfg, cookie, app="no-identity-app")
    assert r.status_code == 403 and "ticket=" not in r.headers.get("location", "")


def test_an_application_with_no_host_gets_no_ticket(client, cfg, pool, world, apps):
    cookie, _token = session_of(pool, cfg, world, "alice")
    assert asked(client, cfg, cookie, app="never-installed").status_code in (403, 404)


def test_a_ticket_names_the_person_and_never_carries_the_session(client, cfg, pool, world, apps):
    cookie, _token = session_of(pool, cfg, world, "alice")
    _parts, ticket, _state = ticket_from(asked(client, cfg, cookie))
    r = redeem(client, apps["ticket-app"]["key"], ticket)
    assert r.status_code == 200, r.text
    assert r.json()["userid"] == world.users["alice"] and r.json()["email"] == "alice@example.com"
    assert cookie not in r.text and "set-cookie" not in r.headers


def test_a_ticket_is_good_once(client, cfg, pool, world, apps):
    cookie, _token = session_of(pool, cfg, world, "alice")
    _parts, ticket, _state = ticket_from(asked(client, cfg, cookie))
    assert redeem(client, apps["ticket-app"]["key"], ticket).status_code == 200
    assert redeem(client, apps["ticket-app"]["key"], ticket).status_code == 403


def test_a_ticket_is_refused_for_any_other_application(client, cfg, pool, world, apps):
    cookie, _token = session_of(pool, cfg, world, "alice")
    _parts, ticket, _state = ticket_from(asked(client, cfg, cookie))
    assert redeem(client, apps["other-app"]["key"], ticket).status_code == 403
    assert redeem(client, apps["ticket-app"]["key"], ticket).status_code == 403, "a wrong try uses it up"


def test_a_changed_state_is_refused(client, cfg, pool, world, apps):
    cookie, _token = session_of(pool, cfg, world, "alice")
    _parts, ticket, _state = ticket_from(asked(client, cfg, cookie))
    assert redeem(client, apps["ticket-app"]["key"], ticket, state="another-state").status_code == 403


def test_a_ticket_is_refused_after_it_expires(client, cfg, pool, world, apps, monkeypatch):
    assert importlib.util.find_spec("oap.packages.tickets"), "there is no ticket to expire"
    import oap.packages.tickets as tickets
    monkeypatch.setattr(tickets, "LIFETIME_SECONDS", -1)
    cookie, _token = session_of(pool, cfg, world, "alice")
    _parts, ticket, _state = ticket_from(asked(client, cfg, cookie))
    assert redeem(client, apps["ticket-app"]["key"], ticket).status_code == 403


def test_only_the_applications_own_key_redeems(client, cfg, pool, world, apps):
    cookie, _token = session_of(pool, cfg, world, "alice")
    _parts, ticket, _state = ticket_from(asked(client, cfg, cookie))
    assert redeem(client, world.keys["sys"], ticket).status_code == 403
    assert client.post(REDEEM, json={"ticket": ticket, "state": "a-state"}).status_code == 401


def test_a_job_with_no_person_behind_it_gets_no_ticket(client, apps):
    """This much of a job's reach touches the address work; the rest of that requirement is its own row's."""
    r = client.get(START, params={"app": "ticket-app", "state": "x"}, headers={"Authorization": apps["ticket-app"]["key"]}, follow_redirects=False)
    assert r.status_code == 403 and "ticket=" not in r.headers.get("location", "")


def test_a_remade_key_leaves_the_old_one_unable_to_redeem(client, cfg, pool, world, apps):
    """This much of a remade key touches the address work; its journey to the service is its own row's."""
    cookie, _token = session_of(pool, cfg, world, "alice")
    _parts, ticket, _state = ticket_from(asked(client, cfg, cookie, app="other-app"))
    with pool.tx() as tx:
        tx.run("UPDATE oap.api_keys SET revoked_at = now() WHERE id IN (SELECT api_key_id FROM oap.key_limits WHERE app = 'other-app')")
    assert redeem(client, apps["other-app"]["key"], ticket).status_code == 401


# --------------------------------------------------------------------- what the record says about addresses

def test_the_addresses_read_back_from_the_servers_settings(client, world, apps):
    r = client.get(ADDRESSES, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    rows = {row["app"]: row for row in r.json()}
    assert rows["ticket-app"]["host"] == "demo-ticket-app.example.test" and rows["ticket-app"]["own_host"] is False
    assert rows["branded-app"]["host"] == BRAND


def test_the_exception_shows_on_the_record(client, world, apps, host_key):
    uploaded_row = ready(client, world, "own-host-app", permissions=IDENTITY)
    answered = client.get(ADDRESSES, headers=world.h("sys"))
    assert answered.status_code == 200, answered.text
    rows = {row["app"]: row for row in answered.json()}
    assert rows["own-host-app"]["host"] == PLATFORM_HOST and rows["own-host-app"]["own_host"] is True
    assert report(client, host_key, "own-host-app", uploaded_row).status_code == 201
    events = client.get("/api/v2/oap/audit", headers=world.h("sys"), params={"category": "package.install"}).json()
    row = next(e for e in events["events"] if (e.get("detail") or {}).get("sha256") == uploaded_row["sha256"])
    assert row["detail"]["own_host"] is True


@pytest.mark.parametrize("verb", ["put", "post", "patch", "delete"])
def test_no_api_call_changes_an_address(client, world, apps, verb):
    r = client.request(verb.upper(), ADDRESSES, json={"app": "ticket-app", "host": "www.stolen.test", "own_host": True}, headers=world.h("sys"))
    assert r.status_code == 405, r.text
    assert client.get(ADDRESSES, headers=world.h("sys")).status_code == 200


def test_the_addresses_are_a_site_administrators(client, world, apps):
    answered = client.get(ADDRESSES, headers=world.h("admin"))
    assert answered.status_code == 403 and client.get(ADDRESSES, headers=world.h("sys")).status_code == 200


@pytest.mark.parametrize("key, value", [("host", "www.stolen.test"), ("own_host", True), ("own_host_application", "x"), ("certificate", "/tmp/evil.pem")])
def test_a_manifest_cannot_ask_for_an_address(client, world, key, value):
    assert upload(client, world, package("asks-for-" + key.replace("_", "-"), extra={key: value})).status_code == 422


# ------------------------------------------------------------------ the cookie beside the named application

def exception_env(tmp_path, prefix):
    web = tmp_path / "web.json"
    web.write_text(json.dumps({"platform_host": "shared.example.test", "own_host_application": {"app": "lablynx-one", "server_path": "/app-api/", "platform_port": PLATFORM_PORT}}))
    env = tmp_path / "oap.env"
    env.write_text("OAP_BASE_URL=https://shared.example.test\nOAP_SESSION_COOKIE_PATH=/\nOAP_WEB_SETTINGS_FILE=%s\n%s" % (web, "OAP_SESSION_COOKIE_HOST_PREFIX=1\n" if prefix else ""))
    return str(env)


def test_a_platform_beside_the_named_application_needs_the_prefix_to_start(tmp_path):
    with pytest.raises(ValueError):
        settings_mod.load(env_file=exception_env(tmp_path, False))


def test_a_platform_beside_the_named_application_has_the_prefixed_names_at_the_root(tmp_path):
    got = settings_mod.load(env_file=exception_env(tmp_path, True))
    assert sessions.cookie_name(got) == "__Host-oap_session" and sessions.cookie_path(got) == "/"


# -------------------------------------------------------------------- a read from anywhere else, and framing

def browser_headers(site, mode, dest):
    return {"Sec-Fetch-Site": site, "Sec-Fetch-Mode": mode, "Sec-Fetch-Dest": dest}


REFUSED_READS = [("same-site", "cors", "empty"), ("cross-site", "cors", "empty"), ("same-site", "no-cors", "image"), ("cross-site", "no-cors", "script"),
                 ("same-site", "navigate", "iframe"), ("cross-site", "navigate", "iframe"), ("cross-site", "navigate", "object")]


@pytest.mark.parametrize("site, mode, dest", REFUSED_READS)
def test_a_read_from_anywhere_else_is_refused(client, cfg, pool, world, site, mode, dest):
    cookie, _token = session_of(pool, cfg, world)
    r = client.get("/api/v2/oap/session", headers=carrying(cfg, cookie, **browser_headers(site, mode, dest)))
    assert r.status_code == 403, r.text
    assert "csrf_token" not in r.text


@pytest.mark.parametrize("site, mode, dest", [("same-origin", "cors", "empty"), ("none", "navigate", "document"), ("cross-site", "navigate", "document"), ("same-site", "navigate", "document")])
def test_a_read_from_its_own_page_or_a_top_level_navigation_is_answered(client, cfg, pool, world, site, mode, dest):
    cookie, _token = session_of(pool, cfg, world)
    assert client.get("/api/v2/oap/session", headers=carrying(cfg, cookie, **browser_headers(site, mode, dest))).status_code == 200


def test_a_read_with_a_key_is_not_a_browsers(client, world):
    r = client.get("/api/v2/oap/session", headers=dict(world.h("alice"), **browser_headers("cross-site", "cors", "empty")))
    assert r.status_code != 403, r.text


def test_every_route_a_session_reads_refuses_a_call_from_anywhere_else(client, cfg, pool, world):
    cookie, _token = session_of(pool, cfg, world)
    gets = sorted({r.path for r in api_routes(client) if "GET" in r.methods})
    guarded = [p for p in gets if client.get(_concrete(p), follow_redirects=False).status_code == 401]
    assert len(guarded) > 50, "the walk saw %d routes that need a session" % len(guarded)
    answered = {}
    for path in guarded:
        r = client.get(_concrete(path), headers=carrying(cfg, cookie, **browser_headers("same-site", "cors", "empty")), follow_redirects=False)
        if r.status_code != 403:
            answered[path] = r.status_code
    assert answered == {}


@pytest.mark.parametrize("site", ["cross-site", "same-site"])
def test_a_ticket_still_starts_as_a_top_level_navigation(client, cfg, pool, world, apps, site):
    cookie, _token = session_of(pool, cfg, world, "alice")
    r = client.get(START, params={"app": "ticket-app", "state": "a-state"}, follow_redirects=False,
                   headers=carrying(cfg, cookie, **browser_headers(site, "navigate", "document")))
    assert ticket_from(r)[0].netloc == "demo-ticket-app.example.test"


@pytest.mark.parametrize("mode, dest", [("cors", "empty"), ("navigate", "iframe"), ("no-cors", "image")])
def test_a_ticket_does_not_start_any_other_way(client, cfg, pool, world, apps, mode, dest):
    cookie, _token = session_of(pool, cfg, world, "alice")
    r = client.get(START, params={"app": "ticket-app", "state": "a-state"}, follow_redirects=False,
                   headers=carrying(cfg, cookie, **browser_headers("same-site", mode, dest)))
    assert r.status_code == 403 and "ticket=" not in r.headers.get("location", "")


def test_every_answer_stays_with_its_own_origin(client, cfg, pool, world):
    cookie, _token = session_of(pool, cfg, world)
    answers = {"(no such route)": client.get("/no/such/route")}
    for route in api_routes(client):
        path = _concrete(route.path)
        if "GET" in route.methods:
            answers[path] = client.get(path, headers=carrying(cfg, cookie), follow_redirects=False)
        else:
            answers[next(iter(route.methods)) + " " + path] = client.request(next(iter(route.methods)), path, json={}, follow_redirects=False)
    assert len(answers) > ROUTE_FLOOR, "the walk saw %d routes" % len(answers)
    missing = sorted(k for k, r in answers.items() if r.headers.get("cross-origin-resource-policy") != "same-origin")
    assert missing == []


def test_no_page_of_the_platform_can_be_framed(client, cfg, pool, world):
    cookie, _token = session_of(pool, cfg, world)
    assert "frame-ancestors 'none'" in saml.post_csp("https://sign-in.example.test/sso")
    for route in api_routes(client):
        if "GET" in route.methods:
            r = client.get(_concrete(route.path), headers=carrying(cfg, cookie), follow_redirects=False)
            if r.headers.get("content-type", "").startswith("text/html"):
                framed = r.headers.get("x-frame-options", "").upper() == "DENY" or "frame-ancestors 'none'" in r.headers.get("content-security-policy", "")
                assert framed, route.path


# -------------------------------------------------------- a domain that also carries another organization's

OTHERS_THERE = dict(SITE, other_organizations=True, lablynx_publisher=OWN_KEY)


def test_lablynxs_key_alone_opens_a_domain_shared_with_others():
    assert HOSTNAME in server_name_of(generated(site=OTHERS_THERE))


@pytest.mark.parametrize("change", [
    {"lablynx_publisher": ""},
    {"own_publishers": [OWN_KEY, FOREIGN_KEY], "publishers_file": FOREIGN},
    {"own_publishers": [FOREIGN_KEY], "publishers_file": publishers_file("theirs.json", FOREIGN_KEY)}])
def test_a_client_key_on_the_list_closes_a_domain_shared_with_others(change):
    with pytest.raises(W.Bad):
        generated(site=dict(OTHERS_THERE, **change))


def test_a_client_key_on_the_list_closes_the_exception_on_such_a_domain():
    with pytest.raises(W.Bad):
        generated(site=dict(EXCEPTION, other_organizations=True, lablynx_publisher=OWN_KEY, own_publishers=[OWN_KEY, FOREIGN_KEY], publishers_file=FOREIGN))


@pytest.mark.parametrize("named", [{"shared_site": True}, {"own_host_application": {"app": "sample-app"}}])
def test_the_host_refuses_a_client_key_on_the_list_on_such_a_domain(tmp_path, named):
    own, other = sample_key(), foreign_publisher(tmp_path)
    web = dict(named, other_organizations=True, lablynx_publisher=own["key_id"], own_publishers=[own["key_id"], other["key_id"]])
    with pytest.raises(Refused):
        a_host(tmp_path, web, [own, other]).verify(SAMPLE_PACKAGE)


def test_the_host_installs_on_such_a_domain_with_lablynxs_key_alone(tmp_path):
    own = sample_key()
    web = {"shared_site": True, "other_organizations": True, "lablynx_publisher": own["key_id"], "own_publishers": [own["key_id"]]}
    assert a_host(tmp_path, web, [own]).verify(SAMPLE_PACKAGE)["name"] == "sample-app"
