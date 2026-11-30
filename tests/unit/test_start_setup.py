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
    kid = start.host_key(pool, pepper_of(cfg), key)
    assert kid and start.host_key(pool, pepper_of(cfg), key) is None      # a second start makes no second key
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
    start.host_key(pool, pepper_of(cfg), old)
    start.host_key(pool, pepper_of(cfg), new)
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
    assert start.host_key(pool, pepper_of(cfg), "not-hex") is None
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
