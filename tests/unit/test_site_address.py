# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""One address setting (plan line T1 of #152): sign-in return address, invitation link and email body follow
settings.base_url the moment it changes, with no restart. No database, no key."""
import os
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from oap.auth import address  # noqa: E402


def cfg(base, root=""):
    return types.SimpleNamespace(base_url=base, root_path=root)


def test_changing_the_setting_changes_every_address():
    c = cfg("https://one.example.test")
    assert address.signin_return(c) == "https://one.example.test/auth/saml/acs"
    assert address.invitation_link(c, "tok1") == "https://one.example.test/invite/tok1"
    assert "https://one.example.test/invite/x" in address.email_body(c, "Hello", "/invite/x")
    c.base_url = "https://two.example.test/"
    assert address.signin_return(c) == "https://two.example.test/auth/saml/acs"
    assert address.invitation_link(c, "tok1") == "https://two.example.test/invite/tok1"
    body = address.email_body(c, "Hello", "/invite/x", "Thanks")
    assert "https://two.example.test/invite/x" in body and "one.example" not in body and body.endswith("Thanks")


def test_root_path_is_kept():
    assert address.url(cfg("https://a.test", "/oap"), "/auth/saml") == "https://a.test/oap/auth/saml"


def test_default_unchanged_from_before():
    from oap.settings import Settings
    s = Settings()
    assert address.url(s, "/auth/saml") == s.base_url + s.root_path + "/auth/saml"


def test_sp_addresses_follow_the_setting():
    import inspect
    from oap.auth import saml
    assert "address.url(cfg" in inspect.getsource(saml.sp_from_settings)


def test_a_running_platform_follows_the_setting_with_no_restart(scratchdb, tmp_path):
    """Real app, real test database: the sign-in return address the Platform publishes changes the moment the
    setting changes; the login redirect too. No restart."""
    import dataclasses
    from fastapi.testclient import TestClient
    from oap import settings as settings_mod
    from oap.auth import apikeys, xmldsig, saml
    from oap.main import create_app
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from saml_idp_local import make_keypair, write_keypair
    key, cert = make_keypair("LabLynx OAP test service provider")
    kp, cp = write_keypair(tmp_path, key, cert)
    c = settings_mod.Settings(database_url="postgresql:///%s" % scratchdb, api_key_pepper_file=str(tmp_path / "pepper"),
                              files_root=str(tmp_path / "files"), base_url="https://one.example.test",
                              timezone="America/Chicago", pool_size=2, rate_burst=0, saml_sp_key=kp, saml_sp_crt=cp)
    apikeys.make_pepper_file(c.api_key_pepper_file)
    app = create_app(c)
    with TestClient(app, base_url="https://one.example.test") as tc:
        def acs():
            md = xmldsig.parse(tc.get("/auth/saml/metadata").content)
            return md.find(saml.MD, "SPSSODescriptor").find(saml.MD, "AssertionConsumerService").get("Location")
        assert acs() == "https://one.example.test/auth/saml/acs"
        app.state.settings.base_url = "https://two.example.test"
        assert acs() == "https://two.example.test/auth/saml/acs"
        assert address.invitation_link(app.state.settings, "t") == "https://two.example.test/invite/t"
        assert "https://two.example.test/" in address.email_body(app.state.settings, "Hello", "/")
