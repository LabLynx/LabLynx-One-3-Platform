# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Release step 4.B3 (#137 step 4.3): the LabLynx OAP changes the demo's new installation needs.

  1. THE RETIRED IMPORT IS REFUSED WHEREVER IT IS PLANTED (#137 R21, R23, A22). A setting it read, its code, a database
     driver it used, or its switch left on in the database stops a release installation from starting, and fails the
     update, restore and handover checks. Each is named; no value is shown.
  2. OLD WRITE ACCESS GETS NOTHING (#137 R24, R73 (1), (2)). A key from another installation (the old site key) is
     refused. The old write-permission job's change (write_exempt) can't be made with read-only access, and even when an
     account is exempt the exemption never comes along on a ticket save. The read-only access the old Studio may be
     given still does the reads it needs.
  3. SAVES WITH TICKETS FOLLOW THE APPROVED SAVE RULE (#137 R37, A36; C16). While read_only is on, every save through a
     ticket's application session is refused, exempt accounts included. After it is turned off, a ticket save succeeds
     exactly when the person's normal team and record rights allow it. Without a valid ticket nothing saves.

Scratch databases only: one for this file from conftest, dropped when it finishes."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import oap  # noqa: E402
from oap.people import handover as H  # noqa: E402

from test_acting_reads import ENTRIES, SESSION, Sealed  # noqa: E402
from test_charter_v12_gaps import READ_ONLY  # noqa: E402
from test_r93_handover import cfg_with, complete  # noqa: E402

DRIVER = "py" "my" "sql"          # one of the retired import's drivers, spelled in pieces
SECRET_VALUE = "/etc/planted/source-db.env"


def checks(problems):
    return [c for c, _w in problems]


def words(problems):
    return " ".join(w for _c, w in problems)


# ------------------------------------------------------------------------------------------------ 1. the retired import
def test_a_clean_installation_has_no_trace_of_the_retired_import(cfg, pool):
    with pool.tx(readonly=True) as tx:
        assert H.old_import_problems(cfg, tx, environ={}) == []


def test_a_planted_setting_in_the_settings_file_is_named_and_its_value_never_shown(cfg, pool, tmp_path):
    c = cfg_with(cfg, tmp_path, complete())
    c.extra["OAP_SOURCE_DB_ENV"] = SECRET_VALUE
    found = H.old_import_problems(c, environ={})
    assert checks(found) == ["old_import"] and "OAP_SOURCE_DB_ENV" in words(found) and SECRET_VALUE not in words(found)


def test_a_planted_setting_in_the_environment_is_named(cfg):
    found = H.old_import_problems(cfg, environ={"OAP_SOURCE_API_BASE": "https://source.example"})
    assert checks(found) == ["old_import"] and "OAP_SOURCE_API_BASE" in words(found) and "source.example" not in words(found)


def test_planted_import_code_is_found(cfg, tmp_path, monkeypatch):
    extra = tmp_path / "planted"
    (extra / "sync").mkdir(parents=True)
    (extra / "sync" / "__init__.py").write_text("")
    monkeypatch.setattr(oap, "__path__", list(oap.__path__) + [str(extra)])
    sys.modules.pop("oap.sync", None)
    found = H.old_import_problems(cfg, environ={})
    assert checks(found) == ["old_import"] and "code" in words(found)


def test_a_planted_database_driver_is_found(cfg, tmp_path, monkeypatch):
    (tmp_path / DRIVER).mkdir()
    (tmp_path / DRIVER / "__init__.py").write_text("")
    monkeypatch.syspath_prepend(str(tmp_path))
    found = H.old_import_problems(cfg, environ={})
    assert checks(found) == ["old_import"] and DRIVER in words(found)


@pytest.mark.parametrize("direction, enabled", [("A", True), ("off", True), ("A", False)])
def test_the_import_switch_left_on_in_the_database_is_found(cfg, pool, direction, enabled):
    with pool.tx() as tx:
        tx.run("UPDATE oap.sync_settings SET direction = :d, enabled = :e WHERE id = 1", d=direction, e=enabled)
    try:
        with pool.tx(readonly=True) as tx:
            found = H.old_import_problems(cfg, tx, environ={})
        assert checks(found) == ["old_import"] and "switched on" in words(found)
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.sync_settings SET direction = 'off', enabled = false WHERE id = 1")


def test_a_release_installation_with_a_plant_does_not_start_and_without_it_does(cfg, tmp_path):
    c = cfg_with(cfg, tmp_path, complete())
    assert H.start_check(c) is not None
    c.extra["OAP_SOURCE_MAP"] = SECRET_VALUE
    with pytest.raises(H.HandoverRefused) as ex:
        H.start_check(c)
    assert "OAP_SOURCE_MAP" in str(ex.value) and SECRET_VALUE not in str(ex.value)


def test_the_update_restore_and_handover_checks_each_name_a_plant(cfg, pool, tmp_path):
    c = cfg_with(cfg, tmp_path, complete())
    c.extra["OAP_SOURCE_TZ"] = "America/Chicago"
    for found in (H.restore_or_update_problems(pool, c, update=True, from_version="1.0.0"),
                  H.restore_or_update_problems(pool, c, update=False), H.handover_check(pool, c)):
        assert "old_import" in checks(found)
    del c.extra["OAP_SOURCE_TZ"]
    assert "old_import" not in checks(H.restore_or_update_problems(pool, c, update=True, from_version="1.0.0"))


def test_an_update_from_todays_line_stays_refused_whatever_else_is_clean(cfg, pool, tmp_path):
    c = cfg_with(cfg, tmp_path, complete())
    found = H.restore_or_update_problems(pool, c, update=True, from_version="0.3.0")
    assert "update_from" in checks(found) and "old_import" not in checks(found)


# --------------------------------------------------------------------------- 2 and 3. old write access and the save rule
@pytest.fixture(scope="module")
def sealed(client, cfg, pool, world, tmp_path_factory):
    s = Sealed(client, cfg, pool, world, tmp_path_factory.mktemp("web"))
    assert not cfg.act_writes_on_live_session       # the release setting: a write needs an open ticket session
    return s


def _read_only(pool, on):
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES ('read_only', :v) ON CONFLICT (name) DO UPDATE "
               "SET value = :v", v="1" if on else "0")


def _exempt(pool, uid, on):
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET write_exempt = :e WHERE id = :u", e=on, u=uid)


def _canwrite(pool, eid, base):
    with pool.tx() as tx:
        tx.run("UPDATE oap.records SET canwrite_base = :w WHERE kind_id = 1 AND id = :i", w=base, i=eid)


def _title(pool, eid):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT title FROM oap.records WHERE kind_id = 1 AND id = :i", i=eid)


@pytest.fixture
def entry(sealed, pool):
    """Alice's entry, team-writable (30), with read_only off and nobody exempt; put back after each test."""
    _read_only(pool, False)
    _canwrite(pool, sealed.entry, 30)
    yield sealed.entry
    _read_only(pool, False)
    _canwrite(pool, sealed.entry, 30)
    for who in ("alice", "bob", "admin", "bea"):
        _exempt(pool, sealed.reach.uid(who), False)


def _save(sealed, opened, eid, title):
    return sealed.client.patch("%s/%d" % (ENTRIES, eid), json={"title": title}, headers=opened.h)


def test_read_only_on_refuses_every_ticket_save_even_for_an_exempt_account(sealed, pool, entry):
    opened = sealed.opened(sealed.site, "alice")
    _read_only(pool, True)
    before = _title(pool, entry)
    for exempt in (False, True):
        _exempt(pool, sealed.reach.uid("alice"), exempt)
        r = _save(sealed, opened, entry, "changed while read-only")
        assert r.status_code == 403 and READ_ONLY in r.text, r.text
        made = sealed.client.post(ENTRIES, json={"title": "new while read-only"}, headers=opened.h)
        assert made.status_code == 403 and READ_ONLY in made.text, made.text
    assert _title(pool, entry) == before


def test_a_ticket_still_opens_its_session_while_read_only_is_on(sealed, pool, entry):
    _read_only(pool, True)
    opened = sealed.opened(sealed.site, "bob")
    assert sealed.client.get("%s/%d" % (ENTRIES, entry), headers=opened.h).status_code == 200


def test_read_only_off_lets_a_ticket_save_exactly_when_normal_rights_allow(sealed, pool, entry):
    alice, bob = sealed.opened(sealed.site, "alice"), sealed.opened(sealed.site, "bob")
    admin, bea = sealed.opened(sealed.site, "admin"), sealed.opened(sealed.site, "bea", team=sealed.b)
    # team-writable: the owner and a team member save; someone of another team doesn't
    assert _save(sealed, alice, entry, "by the owner").status_code == 200
    assert _save(sealed, bob, entry, "by a member").status_code == 200
    bea_h = dict(bea.h)
    assert sealed.client.patch("%s/%d" % (ENTRIES, entry), json={"title": "by another team"}, headers=bea_h).status_code in (403, 404)
    assert _title(pool, entry) == "by a member"
    # owner and team admins only (20): the admin saves, the member doesn't
    _canwrite(pool, entry, 20)
    assert _save(sealed, admin, entry, "by the team admin").status_code == 200
    assert _save(sealed, bob, entry, "by a member again").status_code in (403, 404)
    # owner only (10): only the owner
    _canwrite(pool, entry, 10)
    assert _save(sealed, admin, entry, "by the admin again").status_code in (403, 404)
    assert _save(sealed, alice, entry, "by the owner again").status_code == 200
    assert _title(pool, entry) == "by the owner again"


def test_a_ticket_create_follows_the_teams_own_setting(sealed, pool, entry):
    """Team rights: with 'members may create' off, a member's ticket can't create a record and the team admin's can."""
    bob, admin = sealed.opened(sealed.site, "bob"), sealed.opened(sealed.site, "admin")
    assert sealed.client.post(ENTRIES, json={"title": "member, setting on"}, headers=bob.h).status_code < 300
    with pool.tx() as tx:
        tx.run("UPDATE oap.teams SET users_canwrite_experiments = false WHERE id = :t", t=sealed.a)
    try:
        assert sealed.client.post(ENTRIES, json={"title": "member, setting off"}, headers=bob.h).status_code == 403
        assert sealed.client.post(ENTRIES, json={"title": "admin, setting off"}, headers=admin.h).status_code < 300
    finally:
        with pool.tx() as tx:
            tx.run("UPDATE oap.teams SET users_canwrite_experiments = true WHERE id = :t", t=sealed.a)


def test_an_exempt_account_gains_nothing_on_a_ticket_save_once_read_only_is_off(sealed, pool, entry):
    _canwrite(pool, entry, 10)
    _exempt(pool, sealed.reach.uid("bob"), True)
    bob = sealed.opened(sealed.site, "bob")
    assert _save(sealed, bob, entry, "exempt but not allowed").status_code in (403, 404)


def test_without_a_valid_ticket_nothing_saves(sealed, pool, entry):
    alice = sealed.opened(sealed.site, "alice")
    before = _title(pool, entry)
    no_session = {k: v for k, v in alice.h.items() if k != SESSION}
    made_up = dict(alice.h, **{SESSION: "x" * len(alice.token)})
    other_key = dict(alice.h, Authorization=sealed.team["key"])            # another application's key with alice's token
    for h in (no_session, made_up, other_key):
        r = sealed.client.patch("%s/%d" % (ENTRIES, entry), json={"title": "no ticket"}, headers=h)
        assert r.status_code in (401, 403), r.text
    # a ticket spent once is refused the second time
    cookie = sealed.sign_in("alice")
    t = sealed.ticket(sealed.site, cookie)
    assert sealed.redeem(sealed.site, t).status_code == 200
    assert sealed.redeem(sealed.site, t).status_code >= 400
    assert _title(pool, entry) == before


# ---------------------------------------------------------------------------------------------- 2. old write access
OLD_SITE_KEY = "oap_" + "9" * 8 + "_" + "Z" * 40          # the shape of a key made by another installation


def test_a_key_from_another_installation_is_refused_for_every_old_job(sealed, pool, entry):
    alice = sealed.reach.uid("alice")
    h = {"Authorization": OLD_SITE_KEY}
    assert sealed.client.get("/api/v2/users", headers=h).status_code == 401
    assert sealed.client.patch("/api/v2/users/%d" % alice, json={"write_exempt": 1}, headers=h).status_code == 401
    assert sealed.client.patch("%s/%d" % (ENTRIES, entry), json={"title": "old key"}, headers=h).status_code == 401
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT write_exempt FROM oap.users WHERE id = :u", u=alice) is False


def test_an_application_acting_for_a_site_administrator_cannot_run_the_old_permission_job(sealed, pool, entry):
    keeper = sealed.reach.uid("keeper")
    bob = sealed.reach.uid("bob")
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t) ON CONFLICT DO NOTHING", u=keeper, t=sealed.a)
    opened = sealed.opened(sealed.site, "keeper")
    r = sealed.client.patch("/api/v2/users/%d" % bob, json={"write_exempt": 1}, headers=opened.h)
    assert r.status_code in (403, 404), r.text
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT write_exempt FROM oap.users WHERE id = :u", u=bob) is False


def test_the_old_studios_read_only_access_does_its_reads_and_no_write(sealed, pool, world, entry):
    """R73 (2): at most read-only. The old Studio's reads (platform3x: teams, a team's members, people by email, its own
    account, records) answer; its write-permission job's PATCH and a record save are refused, read_only on or off."""
    ro = world.h("sys_site")                      # a site administrator's key, site scope, can_write false
    alice = sealed.reach.uid("alice")
    for on in (True, False):
        _read_only(pool, on)
        for url in ("/api/v2/teams", "/api/v2/users", "/api/v2/users?team=%d" % sealed.a, "/api/v2/users/me",
                    "%s/%d" % (ENTRIES, entry), ENTRIES):
            assert sealed.client.get(url, headers=ro).status_code == 200, url
        assert sealed.client.patch("/api/v2/users/%d" % alice, json={"write_exempt": 1}, headers=ro).status_code == 403
        assert sealed.client.patch("%s/%d" % (ENTRIES, entry), json={"title": "by the old Studio"}, headers=ro).status_code == 403
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT write_exempt FROM oap.users WHERE id = :u", u=alice) is False
