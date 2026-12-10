# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""#103 R98: the same safe settings on every new installation. On a release installation (one with a setup record)
a required protection cannot be turned off by a settings route or a process setting, a refused change is audited, and
OAP_ACT_WRITES_ON_LIVE_SESSION is never available. A setting a client may choose (R42's session limits) still changes.
An installation without a setup record keeps its present rules."""
REAL_DB_RULES = True      # tests/conftest.py: this file proves the product's own rule (R99)

import pytest

from oap import settings as S
from oap.people import config as CFG

CONFIG = "/api/v2/config"
SOCKET_DB = "postgresql:///lablynx_one"


@pytest.fixture(scope="module", autouse=True)
def site_config_restored(pool):
    with pool.tx() as tx:
        before = tx.all("SELECT name, value, is_secret, value_enc FROM oap.site_config")
    yield
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.site_config")
        for r in before:
            tx.run("INSERT INTO oap.site_config (name, value, is_secret, value_enc) VALUES (:n, :v, :s, :e)",
                   n=r["name"], v=r["value"], s=r["is_secret"], e=r["value_enc"])


@pytest.fixture
def release(cfg):
    """The installation has a setup record named: a release installation (R98, R99)."""
    cfg.extra["OAP_SETUP_RECORD_FILE"] = "/nonexistent/setup.json"
    yield cfg
    cfg.extra.pop("OAP_SETUP_RECORD_FILE", None)


def _env(tmp_path, text):
    f = tmp_path / "oap.env"
    f.write_text(text)
    return str(f)


# ------------------------------------------------------------------ the process settings
def test_the_act_for_setting_refuses_a_release_installation_to_start(tmp_path):
    env = _env(tmp_path, "OAP_ACT_WRITES_ON_LIVE_SESSION=1\nOAP_SETUP_RECORD_FILE=/x/setup.json\n"
                         "OAP_DATABASE_URL=postgresql:///lablynx_one\nOAP_BASE_URL=https://lab.example.org\n")
    with pytest.raises(ValueError, match="OAP_ACT_WRITES_ON_LIVE_SESSION is not available"):
        S.load(env_file=env, overrides={"database_url": "postgresql://oap@db:5432/lablynx_one?sslmode=verify-full",
                                        "database_password_file": _pw(tmp_path)})


def _pw(tmp_path):
    f = tmp_path / "pw"
    f.write_text("p" * 40)
    return str(f)


def test_the_act_for_setting_still_loads_without_a_setup_record(tmp_path):
    env = _env(tmp_path, "OAP_ACT_WRITES_ON_LIVE_SESSION=1\n")
    assert S.load(env_file=env).act_writes_on_live_session is True


def test_the_request_limits_cannot_be_turned_off_on_a_release_installation(tmp_path):
    over = {"database_url": "postgresql://oap@db:5432/lablynx_one?sslmode=verify-full",
            "database_password_file": _pw(tmp_path)}
    env = _env(tmp_path, "OAP_SETUP_RECORD_FILE=/x/setup.json\nOAP_RATE_SUSTAINED=0\nOAP_BASE_URL=https://lab.example.org\n")
    with pytest.raises(ValueError, match="request limits off"):
        S.load(env_file=env, overrides=over)
    ok = S.load(env_file=_env(tmp_path, "OAP_SETUP_RECORD_FILE=/x/setup.json\nOAP_BASE_URL=https://lab.example.org\n"),
                overrides=over)
    assert S.is_release(ok)


def _release_over(tmp_path):
    return {"database_url": "postgresql://oap@db:5432/lablynx_one?sslmode=verify-full",
            "database_password_file": _pw(tmp_path)}


def test_f019_302_a_release_installation_uses_the_host_cookie_names_by_default(tmp_path):
    """3.0.2 review F-019 (ASVS V3.3.1, V3.3.3): the __Host- session and sign-in cookie names are on by default on a
    release installation, with nothing in its settings file asking for them."""
    s = S.load(env_file=_env(tmp_path, "OAP_SETUP_RECORD_FILE=/x/setup.json\nOAP_BASE_URL=https://lab.example.org\n"),
               overrides=_release_over(tmp_path))
    assert s.session_cookie_host_prefix is True


def test_f019_302_a_release_installation_cannot_turn_the_host_cookie_names_off(tmp_path):
    for off in ("0", "false", "off", ""):
        env = _env(tmp_path, "OAP_SETUP_RECORD_FILE=/x/setup.json\nOAP_BASE_URL=https://lab.example.org\n"
                             "OAP_SESSION_COOKIE_HOST_PREFIX=%s\n" % off)
        with pytest.raises(ValueError, match="OAP_SESSION_COOKIE_HOST_PREFIX cannot be off on a release installation"):
            S.load(env_file=env, overrides=_release_over(tmp_path))


def test_f019_302_a_release_installation_whose_cookie_needs_a_path_does_not_start(tmp_path):
    env = _env(tmp_path, "OAP_SETUP_RECORD_FILE=/x/setup.json\nOAP_BASE_URL=https://lab.example.org\n"
                         "OAP_ROOT_PATH=/oap\n")
    with pytest.raises(ValueError, match="path to be /"):
        S.load(env_file=env, overrides=_release_over(tmp_path))


def test_f019_302_without_a_setup_record_the_plain_names_stay_the_default_and_may_be_chosen(tmp_path):
    """A scratch, development or test installation (no setup record) keeps the plain names unless it asks."""
    assert S.load(env_file=_env(tmp_path, "")).session_cookie_host_prefix is False
    assert S.load(env_file=_env(tmp_path, "OAP_SESSION_COOKIE_HOST_PREFIX=0\n")).session_cookie_host_prefix is False


def test_the_limits_may_be_off_without_a_setup_record(tmp_path):
    assert S.load(env_file=_env(tmp_path, "OAP_RATE_SUSTAINED=0\n")).rate_sustained == 0


# ------------------------------------------------------------------ the settings route
@pytest.mark.parametrize("name", sorted(CFG.REQUIRED_PROTECTIONS))
def test_each_required_protection_refuses_a_change_and_the_refusal_is_audited(client, world, pool, release, name):
    want = CFG.REQUIRED_PROTECTIONS[name]
    off = "0" if want == "1" else "1"
    with pool.tx() as tx:
        before = tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'config.refused' AND target = :t", t=name)
    for bad in (off, None):
        r = client.patch(CONFIG, json={name: bad}, headers=world.h("sys"))
        assert r.status_code == 403, r.text
        assert name in r.text
    with pool.tx() as tx:
        after = tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'config.refused' AND target = :t", t=name)
        stored = tx.val("SELECT value FROM oap.site_config WHERE name = :n", n=name)
    assert after == before + 2
    assert stored != off


def test_a_refused_change_changes_nothing_else_in_the_request(client, world, pool, release):
    r = client.patch(CONFIG, json={"saml_strict": "0", "announcement": "hello"}, headers=world.h("sys"))
    assert r.status_code == 403
    with pool.tx() as tx:
        assert tx.val("SELECT value FROM oap.site_config WHERE name = 'announcement'") != "hello"


def test_the_required_value_itself_and_a_session_limit_are_accepted(client, world, release):
    r = client.patch(CONFIG, json={"saml_strict": "1", "announcement": "ok"}, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    r = client.patch(CONFIG, json={"autologout_time": "20", "confirm_open_sessions": 0}, headers=world.h("sys"))
    assert r.status_code in (200, 409), r.text      # a client's own choice (R42): the two-step confirmation, not a refusal of R98
    assert "required protection" not in r.text


def test_without_a_setup_record_the_settings_change_as_before(client, world):
    r = client.patch(CONFIG, json={"saml_strict": "0"}, headers=world.h("sys"))
    assert r.status_code == 200, r.text
    client.patch(CONFIG, json={"saml_strict": "1"}, headers=world.h("sys"))


# ------------------------------------------------------------------ the same on every installation (A105)
def _install(tmp_path, name, url, root):
    d = tmp_path / name
    d.mkdir()
    (d / "pw").write_text("p" * 40)
    s = S.Settings()
    s.database_url = url
    s.database_password_file = str(d / "pw")
    s.extra["OAP_SETUP_RECORD_FILE"] = str(d / "setup.json")
    s.root_path = root
    s.base_url = "https://lab.example.org"
    s.session_cookie_path = "/"               # a release's cookie path is / under any root path (3.0.2 F-019)
    s.session_cookie_host_prefix = True       # as load() makes it on a release installation
    return s


def test_a_hosted_style_and_an_own_server_style_installation_start_with_identical_protections(tmp_path):
    hosted = _install(tmp_path, "hosted", "postgresql://oap@db.internal:5432/lablynx_one?sslmode=verify-full", "")
    own = _install(tmp_path, "own", "postgresql://oap@10.0.0.7:5433/lablynx?sslmode=verify-full", "/oap")
    assert CFG.protective_state(hosted) == CFG.protective_state(own)
    assert CFG.protective_state(hosted)["site"] == CFG.REQUIRED_PROTECTIONS


def test_there_is_no_separate_health_information_mode():
    import re
    from oap import settings as sm
    names = list(sm._MAP) + sorted(CFG.NAMES) + [f for f in S.Settings.__dataclass_fields__]
    assert [n for n in names if re.search(r"hipaa|health_?(info|mode)|phi", n, re.I)] == []


# ------------------------------------------------------------------ the release check
def _check_tool():
    import importlib.util, pathlib
    path = pathlib.Path(__file__).resolve().parents[2] / "tools" / "release" / "required_settings_check.py"
    spec = importlib.util.spec_from_file_location("required_settings_check", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_release_check_refuses_the_act_for_setting_and_limits_off_in_any_shipped_file(tmp_path):
    tool = _check_tool()
    (tmp_path / "stack.yml").write_text("environment:\n  OAP_ACT_WRITES_ON_LIVE_SESSION: \"1\"\n  OAP_RATE_SUSTAINED: 0\n")
    (tmp_path / "oap.env.template").write_text("OAP_ACT_WRITES_ON_LIVE_SESSION=true\n")
    got = {(pathlib_name(p), i) for p, i, _ in tool.scan([str(tmp_path)])}
    assert got == {("stack.yml", 2), ("stack.yml", 3), ("oap.env.template", 1)}
    assert tool.main([str(tmp_path)]) == 1


def pathlib_name(p):
    import os
    return os.path.basename(p)


def test_f019_302_the_release_check_refuses_the_plain_cookie_names_in_any_shipped_file(tmp_path):
    tool = _check_tool()
    (tmp_path / "oap.env").write_text("OAP_SESSION_COOKIE_HOST_PREFIX=0\nOAP_SESSION_COOKIE_HOST_PREFIX=1\n")
    (tmp_path / "stack.yml").write_text("environment:\n  OAP_SESSION_COOKIE_HOST_PREFIX: \"\"\n")
    got = {(pathlib_name(p), i) for p, i, _ in tool.scan([str(tmp_path)])}
    assert got == {("oap.env", 1), ("stack.yml", 2)}


def test_the_release_check_passes_clean_files(tmp_path):
    tool = _check_tool()
    (tmp_path / "ok.env").write_text("# OAP_ACT_WRITES_ON_LIVE_SESSION=1 is never set\nOAP_ACT_WRITES_ON_LIVE_SESSION=0\nOAP_RATE_BURST=60\n")
    assert tool.main([str(tmp_path)]) == 0


def test_the_release_check_scans_what_it_is_pointed_at(tmp_path):
    import importlib.util, pathlib
    path = pathlib.Path(__file__).resolve().parents[2] / "tools" / "release" / "oap_release_check.py"
    spec = importlib.util.spec_from_file_location("oap_release_check_r98", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    (tmp_path / "stack.yml").write_text("OAP_ACT_WRITES_ON_LIVE_SESSION=1\n")
    assert mod.setting_refusals([str(tmp_path)]) and mod.setting_refusals([str(tmp_path)])[0].startswith("R98: ")
    (tmp_path / "stack.yml").write_text("OAP_ACT_WRITES_ON_LIVE_SESSION=0\n")
    assert mod.setting_refusals([str(tmp_path)]) == []
    assert mod.setting_refusals([str(pathlib.Path(path).parents[1] / "deploy"), str(pathlib.Path(path).parents[1] / "build")]) == []
