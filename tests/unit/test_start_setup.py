# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A new client server sets itself up at start (oap/start.py): its first site
administrator, the Host's key and its sign-in provider, each once, each audited, and each left alone when it is there
already. The scratch database starts empty, as a client's does. No identity provider is contacted: the metadata is
handed in."""
import os
import secrets
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap import settings as settings_mod, start  # noqa: E402
from oap.auth import apikeys  # noqa: E402

CERT = "MIIBszCCAVmgAwIBAgIUSIGNINGCERTFORTESTSONLY" + "A" * 40
URL = "https://idp.example.org/metadata.php"


def metadata(_url, allow_http=False):
    return ("""<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
    entityID="https://idp.example.org/saml2/idp/metadata.php">
 <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
  <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
  <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/>
 </md:IDPSSODescriptor>
</md:EntityDescriptor>""" % CERT).encode()


def broken(_url, allow_http=False):
    raise OSError("unreachable")


def audit_count(pool, category, like=""):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT count(*) FROM oap.audit_events WHERE category = :c AND COALESCE(detail::text, '') LIKE :l",
                      c=category, l="%" + like + "%")


def pepper_of(cfg):
    return apikeys.read_pepper(cfg.api_key_pepper_file)


def test_settings_read_the_three_names_and_the_environment_wins(tmp_path, monkeypatch):
    env = tmp_path / "oap.env"
    env.write_text("OAP_IDP_METADATA_URL=https://file.example.org/md\nOAP_FIRST_ADMIN_EMAIL=file@example.org\n"
                   "OAP_HOST_KEY=%s\n" % ("a" * 64))
    monkeypatch.setenv("OAP_IDP_METADATA_URL", "https://env.example.org/md")
    s = settings_mod.load(env_file=str(env))
    assert s.idp_metadata_url == "https://env.example.org/md"
    assert s.first_admin_email == "file@example.org" and s.host_key == "a" * 64
    assert "a" * 64 not in repr(s)                      # the Host's key is never printed
    assert {"OAP_HOST_KEY", "OAP_IDP_METADATA_URL", "OAP_FIRST_ADMIN_EMAIL"} <= set(settings_mod._MAP)


def test_the_first_administrator_is_made_once_in_a_home_team(cfg, pool):
    uid = start.first_admin(pool, "First.Admin@Example.org")
    with pool.tx(readonly=True) as tx:
        u = tx.one("SELECT email, is_sysadmin, validated FROM oap.users WHERE id = :u", u=uid)
        team = tx.one("SELECT t.name, m.is_admin FROM oap.memberships m JOIN oap.teams t ON t.id = m.team_id "
                      "WHERE m.user_id = :u", u=uid)
    assert u["email"] == "first.admin@example.org" and u["is_sysadmin"] and u["validated"]
    assert team["name"] == "Home" and team["is_admin"]
    assert audit_count(pool, "user.update", "OAP_FIRST_ADMIN_EMAIL") == 1
    # once only: a second start, or the same rule after that administrator is gone, changes nothing
    assert start.first_admin(pool, "first.admin@example.org") is None
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET is_sysadmin = false WHERE id = :u", u=uid)
    assert start.first_admin(pool, "someone.else@example.org") is None
    with pool.tx() as tx:
        tx.run("UPDATE oap.users SET is_sysadmin = true WHERE id = :u", u=uid)
        assert tx.val("SELECT count(*) FROM oap.users WHERE email = 'someone.else@example.org'") == 0


def test_the_host_key_from_the_settings_resolves_as_the_host_and_is_registered_once(cfg, pool):
    key = secrets.token_hex(32)
    kid = start.host_key(pool, pepper_of(cfg), key, cfg)
    assert kid and start.host_key(pool, pepper_of(cfg), key, cfg) is None      # a second start makes no second key
    with pool.tx() as tx:
        p = apikeys.resolve(tx, pepper_of(cfg), key)
        stored = tx.val("SELECT hash FROM oap.api_keys WHERE id = :k", k=kid)
    assert p is not None and p.limit["role"] == "host" and p.api_key_id == kid
    assert not p.is_sysadmin and not p.site_scope
    assert key not in stored and len(stored) == 64       # only the HMAC is kept
    with pool.tx() as tx:
        assert apikeys.resolve(tx, pepper_of(cfg), secrets.token_hex(32)) is None    # a made-up key of the same shape
    assert audit_count(pool, "apikey.create", "OAP_HOST_KEY") == 1


def test_a_new_host_key_value_revokes_the_one_an_earlier_value_made(cfg, pool):
    old, new = secrets.token_hex(32), secrets.token_hex(32)
    start.host_key(pool, pepper_of(cfg), old, cfg)
    start.host_key(pool, pepper_of(cfg), new, cfg)
    with pool.tx() as tx:
        assert apikeys.resolve(tx, pepper_of(cfg), old) is None
        assert apikeys.resolve(tx, pepper_of(cfg), new) is not None


def test_a_host_shaped_value_never_resolves_as_an_ordinary_key(cfg, pool):
    """A key of any other role whose HMAC somehow matched would still not be found: only the Host's role is looked at."""
    key = secrets.token_hex(32)
    with pool.tx() as tx:
        uid = tx.val("SELECT id FROM oap.users ORDER BY id LIMIT 1")
        team = tx.val("SELECT id FROM oap.teams ORDER BY id LIMIT 1")
        tx.run("INSERT INTO oap.api_keys (user_id, team_id, name, hash_scheme, hash, can_write) "
               "VALUES (:u, :t, 'not the host', 'hmac-sha256', :h, true)", u=uid, t=team, h=apikeys.digest(pepper_of(cfg), key))
        assert apikeys.resolve(tx, pepper_of(cfg), key) is None


def test_a_malformed_host_key_is_refused_and_logged(cfg, pool, logs):
    assert start.host_key(pool, pepper_of(cfg), "not-hex", cfg) is None
    assert "OAP_HOST_KEY" in logs.text


def test_the_sign_in_provider_is_added_enabled_once_and_a_failed_fetch_waits(cfg, pool):
    done = start.run(settings_mod.Settings(idp_metadata_url=URL), pool, lambda: pepper_of(cfg), fetcher=broken)
    assert done["sign_in_provider"] is None              # logged and left for the next start
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.idps") == 0
    ids = start.sign_in_provider(pool, URL, fetcher=metadata)
    assert len(ids) == 1
    with pool.tx(readonly=True) as tx:
        r = tx.one("SELECT enabled, email_attr, fname_attr, lname_attr, entityid FROM oap.idps WHERE id = :i", i=ids[0])
        sources = tx.val("SELECT count(*) FROM oap.idp_sources WHERE url = :u", u=URL)
    assert r["enabled"] and (r["email_attr"], r["fname_attr"], r["lname_attr"]) == ("email", "firstname", "lastname")
    assert sources == 1
    assert start.sign_in_provider(pool, URL, fetcher=metadata) == []      # a provider exists: nothing more
    assert audit_count(pool, "config.update", "OAP_IDP_METADATA_URL") == 1


def test_a_plain_http_provider_address_is_refused(cfg, pool, logs):
    assert start.sign_in_provider(pool, "http://idp.example.org/md", fetcher=metadata) == []
    assert "OAP_IDP_METADATA_URL" in logs.text


def test_the_platform_runs_the_steps_at_start_and_leaves_an_installation_without_them_alone(cfg, pool):
    from fastapi.testclient import TestClient
    from oap.main import create_app
    key = secrets.token_hex(32)
    c = settings_mod.Settings(**{**cfg.__dict__, "host_key": key, "extra": {}})
    with TestClient(create_app(c)):
        pass
    with pool.tx() as tx:
        assert apikeys.resolve(tx, pepper_of(cfg), key) is not None
    plain = settings_mod.Settings(**{**cfg.__dict__, "extra": {}})
    before = audit_count(pool, "apikey.create")
    with TestClient(create_app(plain)):
        pass
    assert audit_count(pool, "apikey.create") == before


# ------------------------------------------------------------------ R115 (3) (iii): R82's step under the write lock
import contextlib  # noqa: E402
import json  # noqa: E402

from oap import db, writelock  # noqa: E402
from oap.audit import writer as audit_writer  # noqa: E402
from oap.db import scratch  # noqa: E402


@pytest.fixture
def fresh(cfg, tmp_path):
    """A NEW installation: its own empty database (locked, as 0028 makes it), a team, and a protected record with no ended
    credential. Yields (settings, pool, record path)."""
    with contextlib.ExitStack() as st:
        name = st.enter_context(scratch.scratch(cfg.db_params(), suffix="r82_%d_%d" % (os.getpid(), id(tmp_path) % 9999)))
        record = str(tmp_path / "record.json")
        with open(record, "w") as fh:
            json.dump({"current": None, "ended": []}, fh)
        c = settings_mod.Settings(**{**cfg.__dict__, "database_url": "postgresql:///%s" % name,
                                     "write_lock_record_file": record, "extra": {}})
        p = db.Pool(c.db_params(), size=2)
        st.callback(p.close)
        with p.tx() as tx:
            tx.run("INSERT INTO oap.teams (name) VALUES ('Home')")
        assert writelock.is_locked(p, c)
        yield c, p, record


def _host_keys(pool):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT k.id, k.revoked_at IS NOT NULL AS revoked FROM oap.api_keys k JOIN oap.key_limits l "
                      "ON l.api_key_id = k.id AND l.role = 'host' ORDER BY k.id")


def test_while_locked_a_new_installation_gets_its_first_host_key_and_nothing_else(fresh):
    c, pool, _rec = fresh
    key = secrets.token_hex(32)
    users = lambda: pool_count(pool, "oap.users")  # noqa: E731
    before_users = users()
    kid = start.host_key(pool, pepper_of(c), key, c)
    assert kid and [r["id"] for r in _host_keys(pool)] == [kid]
    with pool.tx() as tx:
        p = apikeys.resolve(tx, pepper_of(c), key)
        assert tx.val("SELECT count(*) FROM oap.audit_events WHERE category = 'apikey.create' AND actor_kind = 'system'") == 1
    assert p is not None and p.limit["role"] == "host" and not p.is_sysadmin and not p.site_scope
    assert users() == before_users + 1                  # only the Host's own account
    assert writelock.is_locked(pool, c)                 # and the step never opened the lock


def pool_count(pool, table):
    with pool.tx(readonly=True) as tx:
        return tx.val("SELECT count(*) FROM " + table)


def test_while_locked_the_step_replaces_only_the_hosts_own_key(fresh):
    c, pool, _rec = fresh
    old, new = secrets.token_hex(32), secrets.token_hex(32)
    first = start.host_key(pool, pepper_of(c), old, c)
    with pool.tx() as tx:               # an unrelated key and account that must stay as they are
        uid = tx.val("INSERT INTO oap.users (email, firstname, lastname, validated) VALUES ('p@example.org','P','P',true) "
                     "RETURNING id")
        tx.run("INSERT INTO oap.memberships (user_id, team_id) SELECT :u, id FROM oap.teams LIMIT 1", u=uid)
        other = tx.val("INSERT INTO oap.api_keys (user_id, team_id, name, hash_scheme, hash, can_write) SELECT :u, id, 'p', "
                       "'hmac-sha256', :h, true FROM oap.teams LIMIT 1 RETURNING id", u=uid, h="f" * 64)
    users = pool_count(pool, "oap.users")
    second = start.host_key(pool, pepper_of(c), new, c)
    assert second and second != first
    rows = _host_keys(pool)
    assert [(r["id"], r["revoked"]) for r in rows] == [(first, True), (second, False)]
    with pool.tx() as tx:
        assert apikeys.resolve(tx, pepper_of(c), old) is None and apikeys.resolve(tx, pepper_of(c), new) is not None
        assert tx.val("SELECT revoked_at IS NULL FROM oap.api_keys WHERE id = :k", k=other) is True
        cats = [r["category"] for r in tx.all("SELECT category FROM oap.audit_events WHERE actor_kind = 'system' "
                                              "AND category LIKE 'apikey.%' ORDER BY id")]
    assert cats == ["apikey.create", "apikey.revoke", "apikey.create"]
    assert pool_count(pool, "oap.users") == users
    assert writelock.is_locked(pool, c)


def test_while_locked_an_installation_that_starts_from_a_backup_gets_no_first_host_key(fresh, logs):
    c, pool, rec = fresh
    with open(rec, "w") as fh:
        json.dump({"current": None, "ended": [1]}, fh)      # a manual restore marked every credential ended
    assert start.host_key(pool, pepper_of(c), secrets.token_hex(32), c) is None
    assert _host_keys(pool) == [] and "not new" in logs.text


def test_while_locked_a_database_that_has_had_a_host_key_is_a_replacement_even_if_that_key_was_ended(fresh):
    """Not a first key: an earlier key (ended ones count) makes the step a replacement of the Host's own key, which the
    lock allows."""
    c, pool, _rec = fresh
    start.host_key(pool, pepper_of(c), secrets.token_hex(32), c)
    with pool.tx() as tx:
        tx.run("UPDATE oap.api_keys SET revoked_at = now() WHERE id IN (SELECT api_key_id FROM oap.key_limits "
               "WHERE role = 'host')")
    assert start.host_key(pool, pepper_of(c), secrets.token_hex(32), c)
    assert [r["revoked"] for r in _host_keys(pool)] == [True, False]


@pytest.mark.parametrize("which", ["first", "replacement"])
def test_while_locked_if_the_audit_entry_cant_be_saved_no_key_is_made_or_ended(fresh, monkeypatch, which):
    c, pool, _rec = fresh
    old = secrets.token_hex(32)
    if which == "replacement":
        start.host_key(pool, pepper_of(c), old, c)
    before = _host_keys(pool)
    real = audit_writer.write

    def refusing(tx, actor, category, *a, **k):
        if category == "apikey.create":
            raise RuntimeError("the audit entry can't be saved")
        return real(tx, actor, category, *a, **k)
    monkeypatch.setattr(audit_writer, "write", refusing)
    with pytest.raises(RuntimeError):
        start.host_key(pool, pepper_of(c), secrets.token_hex(32), c)
    monkeypatch.undo()
    assert _host_keys(pool) == before
    if which == "replacement":
        with pool.tx() as tx:
            assert apikeys.resolve(tx, pepper_of(c), old) is not None


def test_with_read_only_on_the_same_limits_hold(fresh):
    c, pool, rec = fresh
    key = secrets.token_hex(32)
    start.host_key(pool, pepper_of(c), key, c)
    with open(rec, "w") as fh:
        json.dump({"current": None, "ended": [2]}, fh)
    with pool.tx() as tx:
        tx.run("INSERT INTO oap.site_config (name, value) VALUES ('read_only', '1')")
    new = secrets.token_hex(32)
    assert start.host_key(pool, pepper_of(c), new, c)       # a replacement of the Host's own key still works


def test_the_platforms_start_makes_the_first_key_on_a_new_locked_installation(fresh):
    c, pool, _rec = fresh
    done = start.run(settings_mod.Settings(**{**c.__dict__, "host_key": secrets.token_hex(32)}), pool, lambda: pepper_of(c))
    assert done["host_key"] and writelock.is_locked(pool, c)


def test_the_platforms_start_makes_no_first_key_on_one_started_from_a_backup(fresh):
    c, pool, rec = fresh
    with open(rec, "w") as fh:
        json.dump({"current": None, "ended": [1]}, fh)
    done = start.run(settings_mod.Settings(**{**c.__dict__, "host_key": secrets.token_hex(32)}), pool, lambda: pepper_of(c))
    assert done["host_key"] is None and _host_keys(pool) == []
