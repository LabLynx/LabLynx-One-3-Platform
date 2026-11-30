# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - one route of the Compatibility API is named, /app/download.php, which a platform keeps beside an application
"""What the address work does beyond its contract tests, test_application_origin.py: the small rules a builder added.

Scratch database and scratch files only. Nothing here reaches a live installation.
"""
import importlib.util
import json
import os
import re
import sys
import tempfile
import types
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from oap import settings as settings_mod
from oap.api import sso
from oap.auth import apikeys, sessions

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(HERE, "deploy", "oap-web-apply.py")

if not os.path.exists(SCRIPT):
    pytest.skip("a published copy: the deploy folder is not part of it", allow_module_level=True)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_packages_api import HOST_KEYS, ready, wanted_row  # noqa: E402

SPEC = importlib.util.spec_from_file_location("oap_web_apply_extra", SCRIPT)
W = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(W)

ROUTE = {"app": "sample-app", "version": "1.0.0", "port": 18200, "folder": "opt/lablynx/apps/sample-app/1.0.0/browser"}
START = "/api/v2/oap/application-tickets/start"
REDEEM = "/api/v2/oap/application-tickets/redeem"


@pytest.fixture
def site(tmp_path):
    cert, key = tmp_path / "c.pem", tmp_path / "c.key"
    cert.write_text("")
    key.write_text("")
    env = tmp_path / "platform.env"
    env.write_text("OAP_SESSION_COOKIE_HOST_PREFIX=1\n")
    return {"apps_domain": "apps.example.test", "host_prefix": "", "platform_host": "lab.other.test", "reserved_hosts": [], "platform_env": str(env),
            "certificate": str(cert), "certificate_key": str(key), "shared_site": False, "own_publishers": ["a1"], "sites": {}}


CERT_FILES = tempfile.TemporaryDirectory(prefix="oap-tickets-test-")
for _name in ("c.pem", "c.key"):
    open(os.path.join(CERT_FILES.name, _name), "w").close()
SITE_APART = {"apps_domain": "apps.example.test", "host_prefix": "", "platform_host": "lab.other.test", "reserved_hosts": [],
              "certificate": os.path.join(CERT_FILES.name, "c.pem"), "certificate_key": os.path.join(CERT_FILES.name, "c.key"), "sites": {}}


def block_at(text, path):
    return re.search(r"location\s+(?:=\s+)?%s\s*\{([^}]*)\}" % re.escape(path), text).group(1)


def test_closing_the_last_application_needs_no_settings(tmp_path, monkeypatch):
    monkeypatch.setattr(W, "SITE_FILE", "/nonexistent/oap-web.json")
    assert W.build(str(tmp_path)) == {}


def test_an_applications_answer_cannot_steer_the_web_server_or_the_host(site):
    block = block_at(W.conf_for(ROUTE, "sample-app.json", site=site), "/api/")
    assert "proxy_ignore_headers X-Accel-Redirect;" in block and "proxy_hide_header Strict-Transport-Security;" in block


@pytest.mark.parametrize("path", ["/api/", "/auth/saml/", "/app/download.php"])
def test_the_platforms_paths_do_not_inherit_the_applications_page_policy(site, path):
    """The platform's sign-in page posts to the identity provider under its own policy. A location with an add_header of
    its own inherits none, and without one the application's form-action 'self' would stop every sign-in."""
    site["own_host_application"] = {"app": "sample-app", "server_path": "/app-api/", "platform_port": 8711}
    block = block_at(W.conf_for(ROUTE, "sample-app.json", site=site), path)
    assert "add_header" in block and "Content-Security-Policy" not in block


def test_a_port_at_or_above_the_applications_is_no_platform_port(site):
    site["own_host_application"] = {"app": "sample-app", "server_path": "/app-api/", "platform_port": 18200}
    with pytest.raises(W.Bad):
        W.conf_for(ROUTE, "sample-app.json", site=site)


def beside_admin(site, tmp_path, **more):
    """The platform on one domain, and Admin holding sessions on the domain the applications use."""
    publishers = tmp_path / "publishers.json"
    publishers.write_text(json.dumps({"publishers": [{"key_id": "a1"}]}))
    return dict(site, apps_domain="example.app", platform_host="abc.other.test", other_platform_hosts=["abc.example.app"],
                publishers_file=str(publishers), **more)


def test_a_domain_that_shares_another_platform_hosts_site_is_refused_without_the_setting(site, tmp_path):
    with pytest.raises(W.Bad):
        W.conf_for(ROUTE, "sample-app.json", site=beside_admin(site, tmp_path))


def test_it_opens_with_the_setting_and_a_clean_list(site, tmp_path):
    assert "server_name sample-app.example.app;" in W.conf_for(ROUTE, "sample-app.json", site=beside_admin(site, tmp_path) | {"shared_site": True})


def test_with_the_setting_a_foreign_publisher_still_closes_it(site, tmp_path):
    built = beside_admin(site, tmp_path) | {"shared_site": True}
    (tmp_path / "publishers.json").write_text(json.dumps({"publishers": [{"key_id": "a1"}, {"key_id": "b2"}]}))
    with pytest.raises(W.Bad):
        W.conf_for(ROUTE, "sample-app.json", site=built)


def test_an_application_cannot_take_another_platform_host(site, tmp_path):
    built = beside_admin(site, tmp_path) | {"shared_site": True}
    built["sites"] = {"sample-app": {"host": "abc.example.app", "certificate": site["certificate"], "certificate_key": site["certificate_key"]}}
    with pytest.raises(W.Bad, match="abc.example.app"):
        W.conf_for(ROUTE, "sample-app.json", site=built)
    from oap.packages import tickets
    assert tickets.address(built, "sample-app") is None


@pytest.mark.parametrize("domain", ["abc.example.app", "apps.abc.example.app"])
def test_the_domain_cannot_be_or_lie_below_another_platform_host(site, tmp_path, domain):
    with pytest.raises(W.Bad):
        W.conf_for(ROUTE, "sample-app.json", site=beside_admin(site, tmp_path) | {"shared_site": True, "apps_domain": domain})


@pytest.mark.parametrize("others", ["abc.example.app", ["not a host; }"], [7]])
def test_other_platform_hosts_are_held_to_the_same_shape(site, tmp_path, others):
    with pytest.raises(W.Bad):
        W.conf_for(ROUTE, "sample-app.json", site=beside_admin(site, tmp_path) | {"other_platform_hosts": others})


@pytest.mark.parametrize("key, value", [("OAP_APPS_DOMAIN", "elsewhere.test"), ("OAP_APPS_HOST_PREFIX", "other-")])
def test_the_platform_will_not_start_when_its_settings_and_the_web_settings_disagree(tmp_path, key, value):
    web = tmp_path / "web.json"
    web.write_text(json.dumps({"apps_domain": "example.test", "host_prefix": "demo-", "platform_host": "127.0.0.1"}))
    env = tmp_path / "oap.env"
    env.write_text("OAP_WEB_SETTINGS_FILE=%s\n%s=%s\n" % (web, key, value))
    with pytest.raises(ValueError):
        settings_mod.load(env_file=str(env))


def test_a_web_settings_file_that_cannot_be_read_stops_the_platform(tmp_path):
    web = tmp_path / "web.json"
    web.write_text("not json")
    env = tmp_path / "oap.env"
    env.write_text("OAP_WEB_SETTINGS_FILE=%s\n" % web)
    with pytest.raises(ValueError):
        settings_mod.load(env_file=str(env))


@pytest.mark.parametrize("value, on", [("", False), ("0", False), ("off", False), ("1", True), ("yes", True)])
def test_the_cookie_prefix_is_off_unless_it_is_asked_for(tmp_path, value, on):
    env = tmp_path / "oap.env"
    env.write_text("OAP_BASE_URL=https://x.example.test\nOAP_SESSION_COOKIE_HOST_PREFIX=%s\n" % value)
    assert settings_mod.load(env_file=str(env)).session_cookie_host_prefix is on


@pytest.mark.parametrize("prefix, wanted", [(True, "/"), (False, "/oap/auth/saml")])
def test_a_sign_in_in_progress_keeps_a_path_a_browser_will_accept(prefix, wanted):
    cfg = settings_mod.Settings(root_path="/oap", session_cookie_host_prefix=prefix)
    request = types.SimpleNamespace(app=types.SimpleNamespace(state=types.SimpleNamespace(settings=cfg)))
    assert sso._cookie_path(request) == wanted


def test_sign_in_comes_back_to_the_ticket(client):
    where = client.get(START, params={"app": "any-app", "state": "s&t"}, follow_redirects=False).headers["location"]
    back = parse_qs(urlsplit(where).query)["next"][0]
    assert urlsplit(unquote(back)).path == START and parse_qs(urlsplit(back).query) == {"app": ["any-app"], "state": ["s&t"]}


@pytest.mark.parametrize("body", [None, [], {}, {"ticket": "x"}, {"ticket": "a.b", "state": "x"}, {"ticket": 7, "state": "x"}, {"ticket": "é.é", "state": "x"}])
def test_something_that_is_no_ticket_is_a_plain_refusal(client, world, body):
    assert client.post(REDEEM, json=body, headers=world.h("sys")).status_code == 403


def test_a_ticket_someone_else_signed_is_refused(client, cfg, world):
    from oap.packages import tickets
    forged = tickets.make(b"another server's pepper", "any-app", 1, "x")
    assert client.post(REDEEM, json={"ticket": forged, "state": "x"}, headers=world.h("sys")).status_code == 403


def test_each_person_told_to_an_application_is_on_the_audit_log(client, cfg, pool, world, tmp_path):
    web = tmp_path / "web.json"
    web.write_text(json.dumps({"apps_domain": "example.test", "host_prefix": "", "platform_host": "lab.other.test"}))
    cfg.web_settings_file = str(web)
    host_key = client.post(HOST_KEYS, json={"name": "the check's Host"}, headers=world.h("sys")).json()["key"]
    ready(client, world, "audited-app", permissions=("api:identity.read",))
    key = wanted_row(client, {"Authorization": host_key}, "audited-app")["app_key"]
    with pool.tx() as tx:
        cookie = sessions.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), world.users["alice"], world.teams["A"])
    answer = client.get(START, params={"app": "audited-app", "state": "x"}, headers={"Cookie": "oap_session=" + cookie}, follow_redirects=False)
    assert answer.headers["cache-control"] == "no-store" and answer.headers["referrer-policy"] == "no-referrer"
    ticket = parse_qs(urlsplit(answer.headers["location"]).fragment)["ticket"][0]
    assert client.post(REDEEM, json={"ticket": ticket, "state": "x"}, headers={"Authorization": key}).status_code == 200
    events = client.get("/api/v2/oap/audit", headers=world.h("sys"), params={"category": "application.identity"}).json()["events"]
    assert [e["detail"] for e in events] == [{"app": "audited-app"}]


@pytest.mark.parametrize("site", ["same-origin", "same-site", "cross-site", "none"])
def test_a_frame_gets_neither_a_ticket_nor_a_sign_in_wherever_it_sits(client, site):
    """The rule is about the whole tab moving, so it holds for a page on the platform's own address too, and with nobody
    signed in, where a frame would otherwise be walked into sign-in."""
    headers = {"Sec-Fetch-Site": site, "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe"}
    assert client.get(START, params={"app": "any-app", "state": "x"}, headers=headers, follow_redirects=False).status_code == 403


@pytest.mark.parametrize("status, kept", [("3", False), ("1", True)])
def test_under_systemd_the_host_asks_what_the_web_step_itself_exited_with(tmp_path, status, kept):
    """systemctl start answers 1 for any failed unit, so the exit code alone would never say the step closed everything."""
    (tmp_path / "etc/oap-host/routes").mkdir(parents=True)
    (tmp_path / "etc/oap-host/host.json").write_text(json.dumps({
        "commands": {"web_reload": ["/bin/sh", "-c", "exit 1"], "web_status": ["/bin/sh", "-c", "echo " + status], "service": ["/bin/true"]}}))
    route = tmp_path / "etc/oap-host/routes/sample-app.json"
    route.write_text("{}")
    sys.path.insert(0, os.path.join(HERE, "host"))
    from oap_host.host import Host
    Host(str(tmp_path)).remove({"app": "sample-app", "version": "1.0.0", "sha256": "0" * 64, "action": "remove"})
    assert route.exists() is kept


def test_a_bad_route_does_not_hide_settings_that_close_everything(tmp_path, monkeypatch):
    (tmp_path / "bad.json").write_text(json.dumps({"app": "bad", "version": "1.0.0", "port": 1}))
    monkeypatch.setattr(W, "SITE_FILE", "/nonexistent/oap-web.json")
    with pytest.raises(W.Closed):
        W.build(str(tmp_path))


# ------------------------------------------------------------------------------------- what the review's second pass named

ARABIC_ONE = "\u0661"


@pytest.mark.parametrize("version", [ARABIC_ONE + ".0.0", "1." + ARABIC_ONE + ".0"])
def test_a_version_digit_that_is_not_ascii_is_refused_by_all_three(version):
    from oap.packages import manifest as M
    sys.path.insert(0, os.path.join(HERE, "host"))
    from oap_host import package as P
    assert not M.VERSION.match(version) and not P.VERSION.match(version) and not W.VERSION.match(version)


def exception_site(site):
    return dict(site, own_host_application={"app": "sample-app", "server_path": "/app-api/", "platform_port": 8711})


def test_the_applications_path_beside_the_platform_carries_one_origin_header(site):
    """The block's header reaches /app-api/, so the application's own has to stop at the proxy or there would be two."""
    text = W.conf_for(ROUTE, "sample-app.json", site=exception_site(site))
    assert "proxy_hide_header Cross-Origin-Resource-Policy;" in block_at(text, "/app-api/")
    assert "add_header" not in block_at(text, "/app-api/")
    assert text.split("location", 1)[0].count('add_header Cross-Origin-Resource-Policy "same-origin" always;') == 1


def web_step_folders(tmp_path, monkeypatch, site):
    routes, output, nginx = tmp_path / "routes", tmp_path / "output", tmp_path / "nginx"
    routes.mkdir()
    output.mkdir()
    nginx.write_text("#!/bin/sh\nexit 0\n")
    nginx.chmod(0o755)
    (tmp_path / "oap-web.json").write_text(json.dumps(site))
    monkeypatch.setattr(W, "ROUTES", str(routes))
    monkeypatch.setattr(W, "OUTPUT", str(output))
    monkeypatch.setattr(W, "NGINX", str(nginx))
    monkeypatch.setattr(W, "RELOAD", [sys.executable, "-c", "pass"])
    monkeypatch.setattr(W, "SITE_FILE", str(tmp_path / "oap-web.json"))
    (output / "sample-app.conf").write_text("open today")
    return routes, output


def test_a_bad_route_does_not_hide_a_settings_file_that_exists_and_fails(tmp_path, monkeypatch, site):
    routes, output = web_step_folders(tmp_path, monkeypatch, dict(site, shared_site=True, own_publishers=[]))
    (routes / "bad.json").write_text(json.dumps({"app": "bad", "version": "1.0.0", "port": 1}))
    with pytest.raises(W.Closed):
        W.build(str(routes))
    assert W.main() == 3 and os.listdir(output) == []


def test_closing_keeps_the_platforms_own_paths_on_the_host_it_shares(tmp_path, monkeypatch, site):
    """Settings that fail for the application must not take the platform off the host people sign in at."""
    broken = dict(exception_site(site), other_organizations=True, lablynx_publisher="not-on-the-list")
    routes, output = web_step_folders(tmp_path, monkeypatch, broken)
    (routes / "sample-app.json").write_text(json.dumps(ROUTE))
    assert W.main() == 3
    assert os.listdir(output) == ["sample-app.conf"]
    text = (output / "sample-app.conf").read_text()
    for path in ("/api/", "/auth/saml/", "/app/download.php"):
        assert "127.0.0.1:%d" % 8711 in block_at(text, path)
    assert "server_name lab.other.test;" in text and "location / { return 404; }" in text
    assert "/app-api/" not in text and "18200" not in text and "root " not in text


def test_closing_keeps_nothing_with_no_application_at_that_host(tmp_path, monkeypatch, site):
    broken = dict(exception_site(site), other_organizations=True, lablynx_publisher="not-on-the-list")
    routes, output = web_step_folders(tmp_path, monkeypatch, broken)
    (routes / "other-app.json").write_text(json.dumps(dict(ROUTE, app="other-app", folder=None)))
    assert W.main() == 3 and os.listdir(output) == []


def test_closing_with_no_settings_at_all_keeps_nothing(tmp_path, monkeypatch, site):
    routes, output = web_step_folders(tmp_path, monkeypatch, exception_site(site))
    (routes / "sample-app.json").write_text(json.dumps(ROUTE))
    os.unlink(W.SITE_FILE)
    assert W.main() == 3 and os.listdir(output) == []


# ------------------------------------------------------------------------------------- what the Host's account can plant

def test_a_route_file_that_is_a_symlink_is_refused(tmp_path):
    """The step runs as root and the Host's account writes that folder, so a link could make root read any file."""
    routes, target = tmp_path / "routes", tmp_path / "elsewhere.json"
    routes.mkdir()
    target.write_text(json.dumps(ROUTE))
    (routes / "sample-app.json").symlink_to(target)
    with pytest.raises(W.Bad, match="symlink|plain file"):
        W.build(str(routes), site=SITE_APART)


def test_a_route_file_that_is_a_pipe_cannot_hang_the_step(tmp_path):
    routes = tmp_path / "routes"
    routes.mkdir()
    os.mkfifo(str(routes / "sample-app.json"))
    with pytest.raises(W.Bad, match="symlink|plain file"):
        W.build(str(routes), site=SITE_APART)


def test_a_plain_route_file_still_opens(tmp_path):
    routes = tmp_path / "routes"
    routes.mkdir()
    (routes / "sample-app.json").write_text(json.dumps(ROUTE))
    assert list(W.build(str(routes), site=SITE_APART)) == ["sample-app.conf"]


def test_nginx_does_not_follow_a_link_the_hosts_account_put_in_an_application(site):
    block = block_at(W.conf_for(ROUTE, "sample-app.json", site=site), "/")
    assert "disable_symlinks on;" in block


# ------------------------------------------------------------------ a lablynxone stack's own site
# On a lablynxone stack the platform has no web settings file: the stack's front serves LabLynx.One on the stack's own
# site with the platform at /oap there, and the stack file names that site to the Host (LABLYNXONE_SITE_*) and to
# the platform (OAP_SITE_APP, OAP_SITE_ADDRESS). Without the platform's half, every ticket was refused with "This
# application cannot ask who is signed in." (first seen in a practice load run on a test stack).
STACK_SITE = "https://site-teams.example.org"


def _ticket_answer(client, cfg, pool, world, app):
    with pool.tx() as tx:
        cookie = sessions.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), world.users["alice"], world.teams["A"])
    return client.get(START, params={"app": app, "state": "s"}, headers={"Cookie": "oap_session=" + cookie}, follow_redirects=False)


def test_on_a_stack_the_named_application_gets_its_ticket_at_the_stacks_site(client, cfg, pool, world):
    keep = (cfg.web_settings_file, getattr(cfg, "site_app", ""), getattr(cfg, "site_address", ""))
    try:
        cfg.web_settings_file = ""                       # as on a stack: the api service is given no web settings file
        host_key = client.post(HOST_KEYS, json={"name": "the stack's Host"}, headers=world.h("sys")).json()["key"]
        ready(client, world, "lablynx-one", permissions=("api:identity.read",))
        ready(client, world, "stack-other", permissions=("api:identity.read",))
        key = wanted_row(client, {"Authorization": host_key}, "lablynx-one")["app_key"]
        cfg.site_app, cfg.site_address = "", ""
        refused = _ticket_answer(client, cfg, pool, world, "lablynx-one")
        assert refused.status_code == 403 and "cannot ask who is signed in" in refused.text      # what the run met
        cfg.site_app, cfg.site_address = "lablynx-one", STACK_SITE
        answer = _ticket_answer(client, cfg, pool, world, "lablynx-one")
        assert answer.status_code == 302, answer.text
        where = urlsplit(answer.headers["location"])
        assert (where.scheme, where.netloc, where.path) == ("https", "site-teams.example.org", "/")
        ticket = parse_qs(where.fragment)["ticket"][0]
        assert client.post(REDEEM, json={"ticket": ticket, "state": "s"}, headers={"Authorization": key}).status_code == 200
        # only the application the stack names gets the site: another still has no address here
        assert _ticket_answer(client, cfg, pool, world, "stack-other").status_code == 403
        listed = {r["app"]: r["host"] for r in client.get("/api/v2/oap/addresses", headers=world.h("sys")).json()}
        assert listed.get("lablynx-one") == "site-teams.example.org" and listed.get("stack-other") is None
    finally:
        cfg.web_settings_file, cfg.site_app, cfg.site_address = keep


@pytest.mark.parametrize("lines", ["OAP_SITE_APP=lablynx-one\n", "OAP_SITE_ADDRESS=%s\n" % STACK_SITE,
                                   "OAP_SITE_APP=lablynx-one\nOAP_SITE_ADDRESS=http://site-teams.example.org\n",
                                   "OAP_SITE_APP=lablynx-one\nOAP_SITE_ADDRESS=%s/oap\n" % STACK_SITE,
                                   "OAP_SITE_APP=Not An App\nOAP_SITE_ADDRESS=%s\n" % STACK_SITE])
def test_the_platform_does_not_start_on_half_or_a_malformed_stack_site(tmp_path, lines):
    env = tmp_path / "oap.env"
    env.write_text(lines)
    with pytest.raises(ValueError):
        settings_mod.load(env_file=str(env))


def test_the_stack_site_setting_is_read(tmp_path):
    env = tmp_path / "oap.env"
    # as a stack gives it: the Platform at its own https address with the __Host- names (the hand-over refuses without them)
    env.write_text("OAP_SITE_APP=lablynx-one\nOAP_SITE_ADDRESS=%s\nOAP_BASE_URL=https://site-platform.example.org\n"
                   "OAP_SESSION_COOKIE_HOST_PREFIX=1\n" % STACK_SITE)
    assert settings_mod.stack_site(settings_mod.load(env_file=str(env))) == ("lablynx-one", "site-teams.example.org")
