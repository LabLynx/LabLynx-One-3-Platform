# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Holes an independent review found in the address work, each stated as what must hold.

Written before the fixes, as their contract. What these add for whoever builds them:

  A name, a version or a host holds no whitespace, a trailing newline included. A pattern ending in $ passes one, and in
  nginx a newline ends a word, so a server_name of "demo-x\\n.example.test" claims the whole domain.

  The web step. A name nginx reports as conflicting is a refusal when one of the new files carries it. oap-web.json gains
  platform_env, the platform's settings file: on a shared site, or beside the named application, it must say
  OAP_SESSION_COOKIE_HOST_PREFIX=1, or no route opens. It exits CLOSED, which is 3, when the server's settings do not hold:
  every application's file is then gone from its folder and the web server reloaded, so a broken list closes what was open.

  The Host. With no web_settings in host.json it still reads /usr/local/lib/oap/oap-web.json when that file is there. A
  removal goes on when the web step exits CLOSED, because the address is closed.

  The platform. A web settings file that is named and missing stops it starting, and so does a platform_host that is
  neither the base address's host nor one of other_platform_hosts.

Scratch database and scratch files only. Nothing here reaches a live installation.
"""
import json
import os
import sys
from urllib.parse import parse_qs, urlsplit

import pytest

from oap import settings as settings_mod
from oap.auth import apikeys, sessions
from oap.packages import manifest as M
from oap.packages import tickets

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(HERE, "deploy", "oap-web-apply.py")
DEPLOY = os.path.join(HERE, "deploy")

if not os.path.exists(SCRIPT):
    pytest.skip("a published copy: the deploy folder is not part of it", allow_module_level=True)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_application_origin import (APART, BRAND, BRANDED, CLEAN, EXCEPTION, FOREIGN, GOOD, SAMPLE_PACKAGE, SITE, Host, Refused, W,  # noqa: E402
                                     a_host, block_at, foreign_publisher, named, sample_key, scratch_file)
from test_packages_api import HOST_KEYS, ready, wanted_row  # noqa: E402

START = "/api/v2/oap/application-tickets/start"
REDEEM = "/api/v2/oap/application-tickets/redeem"
TRUE = [sys.executable, "-c", "pass"]
CLOSED = 3


def complete_manifest(**change):
    return dict({"format": 1, "kind": "application", "name": "sample-app", "version": "1.0.0", "publisher": "Test Publisher",
                 "requires": {"oap": ">=0.0.1"}, "depends": [], "permissions": [], "health": "/healthz",
                 "files": {"server/app.py": "0" * 64}}, **change)


# --------------------------------------------------------------------- a newline is no part of a name

@pytest.mark.parametrize("app", ["studio\n", "sample-app\n"])
def test_a_route_named_with_a_newline_is_refused(app):
    with pytest.raises(W.Bad):
        W.conf_for(dict(named(app), folder=None), app + ".json", site=SITE)


def test_a_route_versioned_with_a_newline_is_refused():
    with pytest.raises(W.Bad):
        W.conf_for(dict(GOOD, version="1.0.0\n", folder=None), "sample-app.json", site=SITE)


def test_a_route_file_named_with_a_newline_opens_nothing(tmp_path):
    app = "studio\n"
    (tmp_path / (app + ".json")).write_text(json.dumps(dict(named(app), folder=None)))
    with pytest.raises(W.Bad):
        W.build(str(tmp_path), site=SITE)


@pytest.mark.parametrize("key, value", [("name", "sample-app\n"), ("version", "1.0.0\n")])
def test_the_platform_refuses_a_manifest_with_a_newline(key, value):
    with pytest.raises(Exception, match="not a"):
        M.check(complete_manifest(**{key: value}))


def test_the_platform_takes_the_same_manifest_without_one():
    M.check(complete_manifest())


@pytest.mark.parametrize("key, value", [("name", "sample-app\n"), ("version", "1.0.0\n")])
def test_the_host_refuses_a_manifest_with_a_newline(key, value):
    with pytest.raises(Refused):
        Host.well_formed(complete_manifest(**{key: value}))


def test_the_host_takes_the_same_manifest_without_one():
    Host.well_formed(complete_manifest())


def test_a_name_with_a_newline_has_no_address():
    assert tickets.address(SITE, "sample-app\n") is None


@pytest.mark.parametrize("site", [
    dict(SITE, apps_domain="example.test\n"),
    dict(SITE, platform_host="demo-platform.example.test\n"),
    dict(SITE, host_prefix="demo-\n"),
    dict(SITE, other_platform_hosts=["lab.example.test\n"]),
    dict(BRANDED, sites={"sample-app": dict(BRANDED["sites"]["sample-app"], host=BRAND + "\n")}),
    dict(EXCEPTION, own_host_application=dict(EXCEPTION["own_host_application"], server_path="/app-api/\n"))],
    ids=["domain", "platform", "prefix", "other-platform", "brand", "server-path"])
def test_the_settings_are_held_to_the_same_rule(site):
    with pytest.raises(W.Bad):
        W.conf_for(GOOD, "sample-app.json", site=site)


@pytest.mark.parametrize("host", ["demo-x\n.example.test", "demo-x .example.test", "demo-x\t.example.test"])
def test_whatever_makes_the_host_no_whitespace_reaches_server_name(monkeypatch, host):
    """A second wall: a pattern can be weakened later, and nginx would take the second word as a host of its own."""
    monkeypatch.setattr(W, "host_of", lambda _app, _site: host)
    with pytest.raises(W.Bad):
        W.conf_for(GOOD, "sample-app.json", site=SITE)


def nginx_says(text):
    return [sys.executable, "-c", "import sys; sys.stderr.write(%r)" % text]


def marker(path):
    return [sys.executable, "-c", "open(%r, 'w').close()" % str(path)]


CONFLICT = 'nginx: [warn] conflicting server name "%s" on 0.0.0.0:443, ignored\nnginx: configuration file /etc/nginx/nginx.conf test is successful\n'
NEW = {"new-app.conf": "server {\n    listen 443 ssl;\n    server_name demo-new-app.example.test;\n}\n"}


def test_a_conflict_on_a_name_it_wrote_is_a_refusal(tmp_path):
    """nginx -t passes and drops one of the two blocks with a warning, so which one answers depends on file order."""
    output, reloaded = tmp_path / "out", tmp_path / "reloaded"
    output.mkdir()
    (output / "old.conf").write_text("the old settings")
    with pytest.raises(W.Bad):
        W.apply(NEW, str(output), nginx_says(CONFLICT % "demo-new-app.example.test"), marker(reloaded))
    assert [p.name for p in output.iterdir()] == ["old.conf"] and (output / "old.conf").read_text() == "the old settings"
    assert not reloaded.exists()


def test_a_conflict_on_someone_elses_name_is_not_the_steps_to_judge(tmp_path):
    output, reloaded = tmp_path / "out", tmp_path / "reloaded"
    output.mkdir()
    W.apply(NEW, str(output), nginx_says(CONFLICT % "somewhere-else.example.test"), marker(reloaded))
    assert (output / "new-app.conf").exists() and reloaded.exists()


# ------------------------------------------------------------------- what an application's answer can do

@pytest.mark.parametrize("site, path", [(SITE, "/api/"), (EXCEPTION, "/app-api/")], ids=["own-host", "exception"])
def test_an_application_cannot_clear_the_cookies_of_the_whole_domain(site, path):
    """A browser applies Clear-Site-Data to the registrable domain, __Host- cookies included, so one application's server
    would sign a person out of everything on the shared site."""
    assert "proxy_hide_header Clear-Site-Data;" in block_at(W.conf_for(GOOD, "sample-app.json", site=site), path)


# ---------------------------------------------------------------- the Host with no setting in host.json

def host_with_no_setting(tmp_path, web, entries):
    a_host(tmp_path, web, entries)
    (tmp_path / "etc/oap-host/host.json").write_text(json.dumps({"publishers_file": "etc/oap-host/publishers.json"}))
    if web is not None:
        (tmp_path / "usr/local/lib/oap").mkdir(parents=True)
        (tmp_path / "usr/local/lib/oap/oap-web.json").write_text(json.dumps(web))
    (tmp_path / "web.json").unlink()
    return Host(str(tmp_path))


def test_a_host_config_that_names_no_settings_still_keeps_a_shared_site_closed(tmp_path):
    own = sample_key()
    h = host_with_no_setting(tmp_path, {"shared_site": True, "own_publishers": [own["key_id"]]}, [own, foreign_publisher(tmp_path)])
    with pytest.raises(Refused):
        h.verify(SAMPLE_PACKAGE)


def test_a_host_config_that_names_no_settings_still_holds_the_exception_to_the_list(tmp_path):
    h = host_with_no_setting(tmp_path, {"own_host_application": {"app": "sample-app"}, "own_publishers": ["someone-else"]}, [sample_key()])
    with pytest.raises(Refused):
        h.verify(SAMPLE_PACKAGE)


def test_with_no_settings_anywhere_a_host_verifies_as_it_did(tmp_path):
    (tmp_path / "web.json").write_text("{}")
    h = a_host(tmp_path, {}, [sample_key()])
    (tmp_path / "etc/oap-host/host.json").write_text(json.dumps({"publishers_file": "etc/oap-host/publishers.json"}))
    assert Host(str(tmp_path)).verify(SAMPLE_PACKAGE)["name"] == "sample-app" and h


# ------------------------------------------------------------------- the platform's cookies, seen by the web step

ENV_ON = scratch_file("prefix-on.env", "OAP_SESSION_COOKIE_HOST_PREFIX=1\n")


@pytest.mark.parametrize("site", [SITE, EXCEPTION], ids=["shared-site", "exception"])
@pytest.mark.parametrize("env", [
    None, "/nonexistent/oap.env", scratch_file("prefix-absent.env", "OAP_BASE_URL=https://x.example.test\n"),
    scratch_file("prefix-off.env", "OAP_SESSION_COOKIE_HOST_PREFIX=0\n"), scratch_file("prefix-comment.env", "#OAP_SESSION_COOKIE_HOST_PREFIX=1\n")],
    ids=["not-named", "missing", "absent", "off", "comment"])
def test_no_route_opens_unless_the_platforms_settings_hold_the_prefix(site, env):
    with pytest.raises(W.Bad):
        W.conf_for(GOOD, "sample-app.json", site=dict(site, platform_env=env))


def test_a_route_opens_with_the_prefix_on():
    assert "server_name" in W.conf_for(GOOD, "sample-app.json", site=dict(SITE, platform_env=ENV_ON))


def test_off_the_platforms_site_the_web_step_does_not_ask():
    assert "server_name" in W.conf_for(GOOD, "sample-app.json", site=dict(APART, platform_env=None))


def test_the_demos_web_settings_name_the_platforms_settings():
    if not os.path.exists(os.path.join(DEPLOY, "oap-web.demo.json")):
        pytest.skip("a published copy: the demo install's settings are not part of it")
    with open(os.path.join(DEPLOY, "oap-web.demo.json"), encoding="utf-8") as fh:
        assert json.load(fh)["platform_env"] == "/etc/oap-demo/oap.env"


def test_a_web_settings_file_that_is_named_and_missing_stops_the_platform(tmp_path):
    env = tmp_path / "oap.env"
    env.write_text("OAP_BASE_URL=https://x.example.test\nOAP_WEB_SETTINGS_FILE=/nonexistent/oap-web.json\n")
    with pytest.raises(ValueError):
        settings_mod.load(env_file=str(env))


def platform_env_with(tmp_path, web, base="https://lab.example.test"):
    (tmp_path / "web.json").write_text(json.dumps(web))
    env = tmp_path / "oap.env"
    env.write_text("OAP_BASE_URL=%s\nOAP_WEB_SETTINGS_FILE=%s\n" % (base, tmp_path / "web.json"))
    return str(env)


def test_the_platform_will_not_start_under_another_platforms_web_settings(tmp_path):
    """Every rule in the web step is judged against platform_host, so a mistake there would judge the wrong host."""
    with pytest.raises(ValueError):
        settings_mod.load(env_file=platform_env_with(tmp_path, {"platform_host": "elsewhere.example.test"}))


def test_a_port_does_not_hide_another_platforms_web_settings(tmp_path):
    with pytest.raises(ValueError):
        settings_mod.load(env_file=platform_env_with(tmp_path, {"platform_host": "elsewhere.example.test"}, "https://lab.example.test:8443"))


@pytest.mark.parametrize("web", [{"platform_host": "lab.example.test"}, {"platform_host": "elsewhere.example.test", "other_platform_hosts": ["lab.example.test"]}],
                         ids=["platform-host", "other-platform-host"])
def test_the_platform_starts_at_a_host_the_web_settings_name(tmp_path, web):
    assert settings_mod.load(env_file=platform_env_with(tmp_path, web)).base_url == "https://lab.example.test"


# ----------------------------------------------------------------------- a fresh install after the include moved

def part_a():
    path = os.path.join(DEPLOY, "oap-host-part-a.sh")
    if not os.path.exists(path):
        pytest.skip("a published copy: this server's install script is not part of it")
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def test_the_install_looks_for_the_include_where_it_now_lives():
    script = part_a()
    assert "/etc/nginx/conf.d/oap-applications" in script and "conf.d/retired-demo-alias" not in script


def test_the_install_puts_the_web_settings_where_the_host_and_the_web_step_read_them():
    script = part_a()
    assert "oap-web.demo.json" in script and "/usr/local/lib/oap/oap-web.json" in script


# ------------------------------------------------------------------- settings that stop holding close what is open

@pytest.fixture
def web_step(tmp_path, monkeypatch):
    """The folders main() uses, under scratch, with an nginx that passes and a reload that leaves a mark."""
    routes, output = tmp_path / "routes", tmp_path / "output"
    routes.mkdir()
    output.mkdir()
    nginx = tmp_path / "nginx"
    nginx.write_text("#!/bin/sh\nexit 0\n")
    nginx.chmod(0o755)
    reloaded = tmp_path / "reloaded"
    monkeypatch.setattr(W, "ROUTES", str(routes))
    monkeypatch.setattr(W, "OUTPUT", str(output))
    monkeypatch.setattr(W, "NGINX", str(nginx))
    monkeypatch.setattr(W, "RELOAD", marker(reloaded))
    monkeypatch.setattr(W, "SITE_FILE", str(tmp_path / "oap-web.json"))
    for app in ("sample-app", "second-app"):
        (routes / (app + ".json")).write_text(json.dumps(dict(named(app), folder=None)))
        (output / (app + ".conf")).write_text("open today")
    return tmp_path


def write_site(folder, site):
    (folder / "oap-web.json").write_text(json.dumps(site))


def test_a_publisher_off_the_list_closes_what_is_open(web_step):
    write_site(web_step, dict(SITE, publishers_file=FOREIGN, platform_env=ENV_ON))
    assert W.main() == CLOSED
    assert os.listdir(web_step / "output") == [] and (web_step / "reloaded").exists()


def test_settings_that_are_gone_close_what_is_open(web_step):
    assert W.main() == CLOSED
    assert os.listdir(web_step / "output") == [] and (web_step / "reloaded").exists()


def test_one_bad_route_closes_nothing_else(web_step):
    write_site(web_step, dict(SITE, publishers_file=CLEAN, platform_env=ENV_ON))
    (web_step / "routes" / "second-app.json").write_text(json.dumps(dict(named("second-app"), folder=None, port=1)))
    assert W.main() == 1
    assert sorted(os.listdir(web_step / "output")) == ["sample-app.conf", "second-app.conf"]
    assert (web_step / "output" / "second-app.conf").read_text() == "open today"


def host_removing(tmp_path, reload_exit):
    a_host(tmp_path, {}, [sample_key()])
    (tmp_path / "etc/oap-host/host.json").write_text(json.dumps({
        "publishers_file": "etc/oap-host/publishers.json", "web_settings": "web.json",
        "commands": {"web_reload": ["/bin/sh", "-c", "exit %d" % reload_exit], "service": ["/bin/true"]}}))
    (tmp_path / "etc/oap-host/routes").mkdir()
    route = tmp_path / "etc/oap-host/routes/sample-app.json"
    route.write_text(json.dumps(GOOD))
    host = Host(str(tmp_path))
    host.remove({"app": "sample-app", "version": "1.0.0", "sha256": "0" * 64, "action": "remove"})
    return host, route


def test_a_removal_goes_on_when_the_web_step_has_closed_everything(tmp_path):
    host, route = host_removing(tmp_path, CLOSED)
    assert not route.exists() and host.state["pending"][-1]["result"] == "ok"


def test_a_removal_the_web_step_refuses_for_any_other_reason_is_still_a_failure(tmp_path):
    host, route = host_removing(tmp_path, 1)
    assert route.exists() and host.state["pending"][-1]["result"] == "failed"


# ----------------------------------------------------------------------- the platform's paths beside the exception

@pytest.mark.parametrize("path", ["/api/", "/auth/saml/", "/app/download.php"])
def test_the_platforms_paths_cannot_be_framed(path):
    """A location with an add_header of its own inherits none, so the block's frame-ancestors does not reach these."""
    assert 'add_header X-Frame-Options "DENY" always;' in block_at(W.conf_for(GOOD, "sample-app.json", site=EXCEPTION), path)


@pytest.mark.parametrize("path", ["/api/", "/auth/saml/", "/app/download.php"])
def test_the_web_servers_own_answers_stay_with_their_origin_and_the_platforms_header_is_not_doubled(path):
    """nginx answers 502 and 413 itself, with no header from the platform. Two values in one header are no value."""
    block = block_at(W.conf_for(GOOD, "sample-app.json", site=EXCEPTION), path)
    assert 'add_header Cross-Origin-Resource-Policy "same-origin" always;' in block and "proxy_hide_header Cross-Origin-Resource-Policy;" in block


def test_the_files_on_the_platforms_own_host_stay_with_their_origin():
    head = W.conf_for(GOOD, "sample-app.json", site=EXCEPTION).split("location", 1)[0]
    assert 'add_header Cross-Origin-Resource-Policy "same-origin" always;' in head


# ------------------------------------------------------------------------------------- tickets

@pytest.fixture(scope="module")
def web(cfg, tmp_path_factory):
    path = tmp_path_factory.mktemp("web") / "oap-web.json"
    path.write_text(json.dumps({"apps_domain": "example.test", "host_prefix": "", "platform_host": "lab.other.test"}))
    cfg.web_settings_file = str(path)
    return path


@pytest.fixture(scope="module")
def keys(client, world, web):
    host_key = client.post(HOST_KEYS, json={"name": "the check's Host"}, headers=world.h("sys")).json()["key"]
    made = {}
    for app, permissions in (("told-app", ("api:identity.read",)), ("not-told-app", ("api:entries.read",))):
        ready(client, world, app, permissions=permissions)
        made[app] = wanted_row(client, {"Authorization": host_key}, app)["app_key"]
    return made


def ticket_for(client, cfg, pool, world, state="a-state", who="bob"):
    with pool.tx() as tx:
        cookie = sessions.create(tx, apikeys.read_pepper(cfg.api_key_pepper_file), world.users[who], world.teams["A"])
    r = client.get(START, params={"app": "told-app", "state": state}, headers={"Cookie": "oap_session=" + cookie}, follow_redirects=False)
    assert r.status_code == 302, r.text
    return parse_qs(urlsplit(r.headers["location"]).fragment)["ticket"][0]


@pytest.mark.parametrize("made_with, sent", [("None", None), ("['x']", ["x"]), ("7", 7)], ids=["absent", "list", "number"])
def test_a_state_that_is_not_text_is_not_turned_into_text(client, cfg, pool, world, keys, made_with, sent):
    body = {"ticket": ticket_for(client, cfg, pool, world, made_with)}
    if sent is not None:
        body["state"] = sent
    assert client.post(REDEEM, json=body, headers={"Authorization": keys["told-app"]}).status_code == 403


@pytest.mark.parametrize("column", ["deleted_at", "archived_at"])
def test_a_person_gone_since_the_ticket_is_told_to_nobody(client, cfg, pool, world, keys, column):
    ticket = ticket_for(client, cfg, pool, world)
    user = world.users["bob"]
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET %s = now() WHERE id = :u" % column, u=user)
    try:
        r = client.post(REDEEM, json={"ticket": ticket, "state": "a-state"}, headers={"Authorization": keys["told-app"]})
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.users SET %s = NULL WHERE id = :u" % column, u=user)
    assert r.status_code == 403


def test_redeeming_needs_the_permission_as_well_as_a_ticket_for_this_application(client, cfg, world, keys):
    """Asking for a ticket is refused without it. So is presenting one, however the ticket was come by."""
    ticket = tickets.make(apikeys.read_pepper(cfg.api_key_pepper_file), "not-told-app", world.users["bob"], "a-state")
    assert client.post(REDEEM, json={"ticket": ticket, "state": "a-state"}, headers={"Authorization": keys["not-told-app"]}).status_code == 403
