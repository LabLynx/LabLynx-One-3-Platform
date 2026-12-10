# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The setup record's own sign-in provider is turned on at start (work list D.4608; #103 R93 (2), (3), R94), and the
platform has one certificate-fingerprint form (work list D.4601).

#103 R93 (3): "A provider that is not checked in one of these ways is never turned on, and is never turned on
automatically. If its file names several providers, the record must name one, and that's the only one turned on." So on
an installation with a setup record, the start turns on exactly the provider the record names, and only when every
signing certificate the metadata gives it is the one the record's check confirmed (provider.check.fingerprint). Proved
here, against this file's own scratch database, with the metadata handed in (no provider is contacted):

  * a match turns on that one provider (and no other the metadata names), names it for first sign-ins, audits the check;
  * a second start changes nothing, and a provider a site administrator turned off stays off;
  * a certificate that isn't the confirmed one, metadata that can't be read or doesn't name the record's provider, no
    metadata address, or a provider whose multi-factor values aren't listed: nothing is turned on, nothing is kept, and
    the log says why without showing a value; a later start with good values turns it on;
  * nothing else is opened: no setting, key or account beyond R81's first administrator, and the write lock stays on.

D.4601: the fingerprint is the SHA-256 of the certificate's DER. idp_refresh.fingerprint, setup_record._fp (the R93 (3)
check) and api/lockgate.py (a provider-replacement grant) give the same value for the same certificate, whether it comes
as metadata's bare base64 or as PEM. METADATA_7_1 is the public metadata of the provider named by the setup record filed
for release step 7.1 (demo.opensocial.me), and FP_7_1 is the fingerprint that record holds."""
import base64
import inspect
import json
import types

import pytest

from oap import settings as settings_mod, start, writelock
from oap.api import lockgate
from oap.auth import binding
from oap.people import idp_refresh as IR, setup_record as SR

METADATA_7_1 = '<?xml version="1.0"?>\n<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://demo.opensocial.me/simplesaml/saml2/idp/metadata.php">\n  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">\n    <md:KeyDescriptor use="signing">\n      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">\n        <ds:X509Data>\n          <ds:X509Certificate>MIID7TCCAtWgAwIBAgIJALIl3gQ3Y1YdMA0GCSqGSIb3DQEBCwUAMIGMMQswCQYDVQQGEwJVUzEQMA4GA1UECAwHR29lcmdpYTEPMA0GA1UEBwwGU3ltcm5hMRAwDgYDVQQKDAdMYWJseW54MQswCQYDVQQLDAJJVDEZMBcGA1UEAwwQc3NvLnNjaWNsb3VkLm5ldDEgMB4GCSqGSIb3DQEJARYRdWRyYXpAbGFibHlueC5jb20wHhcNMTgxMDE4MDYxOTMwWhcNMjgxMDE3MDYxOTMwWjCBjDELMAkGA1UEBhMCVVMxEDAOBgNVBAgMB0dvZXJnaWExDzANBgNVBAcMBlN5bXJuYTEQMA4GA1UECgwHTGFibHlueDELMAkGA1UECwwCSVQxGTAXBgNVBAMMEHNzby5zY2ljbG91ZC5uZXQxIDAeBgkqhkiG9w0BCQEWEXVkcmF6QGxhYmx5bnguY29tMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEApf1lizoLWD3iWiBFyHIDX4vnmrqmSUDhTPYHKbHJiVtdEjp71yEqZoZMHO9h4yH713+pAWJC9zX2Q7aqiRTw3EVNr26qHwV4fT/jazvk3sdUCEQIBY6wCAKnsCbgu/2CPW4pmZMPEV1YPQZL6huf2E+UAL99RsNf2hjFmxRd6ImUtwJ6d1PkmjJ1PhRXLmDPGvC7vlPXnSGzhXZFcU11nRK0GoB7cH5rddZ+8zMnDlvu66A3oZc41gk/KJsDoJuclltGxzUtYSjpJxf/yHHRbFDndHUFyS8sYbj9JoyPMX5glfJbIbD/uVydFV8URZGFL3dDgGu4oGyqR+qhdP2P+wIDAQABo1AwTjAdBgNVHQ4EFgQUx9y8MoIFhOroxukZbxOwOvJd9wgwHwYDVR0jBBgwFoAUx9y8MoIFhOroxukZbxOwOvJd9wgwDAYDVR0TBAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEALCaeGLmrzHON+/djTI38xr7iJeBWooKz+7wvyhGMNATpPUkqIiRIOjjyIfczA62ENiwgyU/DmS/B9Gr7pLoL9PeR3lkH+VAa0HiLzsDkBydjedfMF6ETHcteYZrwmi0FSEmiXtFblQqX3X3jAnYOD5iKDgosTKtcYx5U/m/AUtmD8mBQlD0LnUY2zSKGUyK4kGnemJjNHnYWwLgbJydUDsujVEqaUlMpeYsDIQ5cvaWVOL5vggi66CnrA4F+j3ITuTu6KDIEympN9zcuvypJy0uEKPm+1TfrGnTwSKQzutdqEvnMHo4vx1VPszag4GA0HRgetN00UbG8j/9J1iLojQ==</ds:X509Certificate>\n        </ds:X509Data>\n      </ds:KeyInfo>\n    </md:KeyDescriptor>\n    <md:KeyDescriptor use="encryption">\n      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">\n        <ds:X509Data>\n          <ds:X509Certificate>MIID7TCCAtWgAwIBAgIJALIl3gQ3Y1YdMA0GCSqGSIb3DQEBCwUAMIGMMQswCQYDVQQGEwJVUzEQMA4GA1UECAwHR29lcmdpYTEPMA0GA1UEBwwGU3ltcm5hMRAwDgYDVQQKDAdMYWJseW54MQswCQYDVQQLDAJJVDEZMBcGA1UEAwwQc3NvLnNjaWNsb3VkLm5ldDEgMB4GCSqGSIb3DQEJARYRdWRyYXpAbGFibHlueC5jb20wHhcNMTgxMDE4MDYxOTMwWhcNMjgxMDE3MDYxOTMwWjCBjDELMAkGA1UEBhMCVVMxEDAOBgNVBAgMB0dvZXJnaWExDzANBgNVBAcMBlN5bXJuYTEQMA4GA1UECgwHTGFibHlueDELMAkGA1UECwwCSVQxGTAXBgNVBAMMEHNzby5zY2ljbG91ZC5uZXQxIDAeBgkqhkiG9w0BCQEWEXVkcmF6QGxhYmx5bnguY29tMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEApf1lizoLWD3iWiBFyHIDX4vnmrqmSUDhTPYHKbHJiVtdEjp71yEqZoZMHO9h4yH713+pAWJC9zX2Q7aqiRTw3EVNr26qHwV4fT/jazvk3sdUCEQIBY6wCAKnsCbgu/2CPW4pmZMPEV1YPQZL6huf2E+UAL99RsNf2hjFmxRd6ImUtwJ6d1PkmjJ1PhRXLmDPGvC7vlPXnSGzhXZFcU11nRK0GoB7cH5rddZ+8zMnDlvu66A3oZc41gk/KJsDoJuclltGxzUtYSjpJxf/yHHRbFDndHUFyS8sYbj9JoyPMX5glfJbIbD/uVydFV8URZGFL3dDgGu4oGyqR+qhdP2P+wIDAQABo1AwTjAdBgNVHQ4EFgQUx9y8MoIFhOroxukZbxOwOvJd9wgwHwYDVR0jBBgwFoAUx9y8MoIFhOroxukZbxOwOvJd9wgwDAYDVR0TBAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEALCaeGLmrzHON+/djTI38xr7iJeBWooKz+7wvyhGMNATpPUkqIiRIOjjyIfczA62ENiwgyU/DmS/B9Gr7pLoL9PeR3lkH+VAa0HiLzsDkBydjedfMF6ETHcteYZrwmi0FSEmiXtFblQqX3X3jAnYOD5iKDgosTKtcYx5U/m/AUtmD8mBQlD0LnUY2zSKGUyK4kGnemJjNHnYWwLgbJydUDsujVEqaUlMpeYsDIQ5cvaWVOL5vggi66CnrA4F+j3ITuTu6KDIEympN9zcuvypJy0uEKPm+1TfrGnTwSKQzutdqEvnMHo4vx1VPszag4GA0HRgetN00UbG8j/9J1iLojQ==</ds:X509Certificate>\n        </ds:X509Data>\n      </ds:KeyInfo>\n    </md:KeyDescriptor>\n    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://demo.opensocial.me/simplesaml/saml2/idp/SingleLogoutService.php"/>\n    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:transient</md:NameIDFormat>\n    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://demo.opensocial.me/simplesaml/saml2/idp/SSOService.php"/>\n  </md:IDPSSODescriptor>\n  <md:ContactPerson contactType="technical">\n    <md:GivenName>Administrator</md:GivenName>\n    <md:EmailAddress>mailto:support@lablynx.com</md:EmailAddress>\n  </md:ContactPerson>\n</md:EntityDescriptor>\n'
FP_7_1 = "5fdf2ec9b7af5242915b38d5b905bf1553d7b54762cb0ae45644924d0f7ab737"
EID_7_1 = "https://demo.opensocial.me/simplesaml/saml2/idp/metadata.php"
URL = "https://md.d4608.invalid/metadata.xml"
OTHER_EID = "https://other.d4608.invalid/idp"
DONE = "oap_record_provider_on"          # the start step's once-only flag (start.RECORD_PROVIDER_DONE)
NIST_MFA = "urn:oasis:names:tc:SAML:2.0:post:ac:classes:nist-800-63:3"


def _cert_body():
    return [x for p, x in IR.parse(METADATA_7_1.encode())[0]["certs"] if p == 0][0]


def _pem(body):
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n" % "\n".join(lines)


# ------------------------------------------------------------------------------------------- D.4601: one fingerprint
def test_the_three_fingerprints_agree_on_the_7_1_metadata_and_give_the_records_value():
    body = _cert_body()
    assert IR.fingerprint(body) == FP_7_1
    assert IR.fingerprint(_pem(body)) == FP_7_1                    # PEM or bare base64, the same certificate
    assert SR._fp(body) == FP_7_1 and SR._fp(_pem(body)) == FP_7_1
    # the R93 (3) check accepts the record's fingerprint for this certificate
    rec = {"providers": [{"entityid": EID_7_1, "mfa_values": [{"value": NIST_MFA, "meaning": "mfa"}]}]}
    import datetime as dt
    check = {"way": "fingerprint", "confirmed_by": "checker@example.com", "fingerprint": FP_7_1,
             "confirmed_at": dt.datetime.now(dt.timezone.utc).isoformat()}
    assert SR.require_check(rec, None, {"check": check}, EID_7_1, [body], changer_email="changer@example.com")[
        "fingerprint"] == FP_7_1


class _Refused(Exception):
    pass


def _grant_ctx(fingerprint, method="POST", path="/api/v2/idps"):
    item = {"route": "PROVIDER", "failed": "https://failed.d4608.invalid/idp", "no_administrator_can_sign_in": True,
            "new": {"entityid": EID_7_1, "address": "https://demo.opensocial.me/", "fingerprint": fingerprint},
            "confirmation": {"by": "contact@customer.example", "at": "2026-12-09T00:00:00Z"}}

    class NoPool:
        def tx(self, **kw):
            raise _Refused("no database here")
    return types.SimpleNamespace(
        principal=types.SimpleNamespace(grant={"details": {"lockout": [item]}}),
        request=types.SimpleNamespace(method=method, url=types.SimpleNamespace(path=path), state=types.SimpleNamespace()),
        pool=NoPool(), actor=None)


def test_a_provider_replacement_grant_names_the_same_fingerprint():
    body = _cert_body()
    new = {"name": "New", "entityid": EID_7_1, "enabled": 0, "certs": [body],
           "endpoints": [{"location": "https://demo.opensocial.me/simplesaml/saml2/idp/SSOService.php"}]}
    assert lockgate._provider_replacement(_grant_ctx(FP_7_1), new, {}) is None
    assert lockgate._provider_replacement(_grant_ctx(FP_7_1.upper()), dict(new, certs=[_pem(body)]), {}) is None
    # the old base64-text form names no certificate
    import hashlib
    text_form = hashlib.sha256(body.encode()).hexdigest()
    with pytest.raises(Exception) as ex:
        lockgate._provider_replacement(_grant_ctx(text_form), new, {})
    assert "isn't the one the grant names" in str(getattr(ex.value, "description", "")) + str(ex.value)


def test_lockgate_and_the_setup_record_use_the_one_function():
    assert "hashlib" not in inspect.getsource(SR._fp)
    src = inspect.getsource(lockgate)
    assert "hashlib" not in src and "SR._fp" not in src and "idp_refresh import fingerprint" in src


# ------------------------------------------------------------------------- D.4608: the record's provider at start
def _metadata(*providers):
    """An EntitiesDescriptor naming each (entityid, base64 cert) given."""
    ents = "".join(
        '<md:EntityDescriptor entityID="%s"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:'
        'protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate>'
        '</ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:'
        'bindings:HTTP-Redirect" Location="https://%s/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>'
        % (eid, cert, eid.split("/")[2]) for eid, cert in providers)
    return ('<?xml version="1.0"?><md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
            'xmlns:ds="http://www.w3.org/2000/09/xmldsig#">%s</md:EntitiesDescriptor>' % ents).encode()


OTHER_CERT = base64.b64encode(b"another provider's certificate, for the test").decode()


def _fetcher(data):
    return lambda _url, allow_http=False: data


def _broken(_url, allow_http=False):
    raise OSError("unreachable")


def _record(fingerprint=FP_7_1, eid=EID_7_1, mfa=True):
    return {"installation": "d4608-test",
            "provider": {"entityid": eid, "check": {"way": "fingerprint", "confirmed_by": "checker@example.com",
                                                    "confirmed_at": "2026-12-09T21:28:44Z", "fingerprint": fingerprint}},
            "providers": [{"entityid": eid, "mfa_values": [{"value": NIST_MFA, "meaning": "mfa"}] if mfa else []}]}


@pytest.fixture
def setup(cfg, tmp_path, pool):
    """A settings object naming a setup record and the metadata address; the providers are cleared before and after."""
    def reset():
        with pool.tx() as tx:
            tx.run("DELETE FROM oap.idps")
            tx.run("DELETE FROM oap.idp_sources")
            tx.run("DELETE FROM oap.site_config WHERE name IN (:a, :b)", a=DONE, b=binding.FIRST)

    def make(record=None, url=URL):
        path = tmp_path / "setup-record.json"
        path.write_text(json.dumps(record if record is not None else _record()))
        return settings_mod.Settings(**{**cfg.__dict__, "idp_metadata_url": url,
                                        "extra": dict(cfg.extra, OAP_SETUP_RECORD_FILE=str(path))})
    reset()
    yield make
    reset()


def _providers(pool):
    with pool.tx(readonly=True) as tx:
        return tx.all("SELECT id, entityid, enabled FROM oap.idps ORDER BY id")


def _run(c, pool, fetcher):
    return start.run(c, pool, lambda: b"x" * 32, fetcher=fetcher)


def test_with_a_setup_record_the_start_turns_on_exactly_the_records_provider(setup, pool):
    c = setup()
    done = _run(c, pool, _fetcher(_metadata((OTHER_EID, OTHER_CERT), (EID_7_1, _cert_body()))))
    rows = _providers(pool)
    assert [(r["entityid"], r["enabled"]) for r in rows] == [(EID_7_1, True)], rows   # the other one isn't even added
    assert done.get("record_provider") == rows[0]["id"] and done["sign_in_provider"] == []
    assert getattr(start, "RECORD_PROVIDER_DONE", None) == DONE
    with pool.tx(readonly=True) as tx:
        assert binding.first_provider(tx) == rows[0]["id"]                              # R94: named for first sign-ins
        check = tx.one("SELECT detail FROM oap.audit_events WHERE category = 'idp.check' ORDER BY id DESC LIMIT 1")
        assert check["detail"]["fingerprint"] == FP_7_1 and check["detail"]["by"] == "start"
        assert check["detail"]["way"] == "fingerprint" and check["detail"]["entityid"] == EID_7_1


def test_the_real_7_1_metadata_turns_on_its_provider(setup, pool):
    _run(setup(), pool, _fetcher(METADATA_7_1.encode()))
    assert [(r["entityid"], r["enabled"]) for r in _providers(pool)] == [(EID_7_1, True)]


def test_a_second_start_changes_nothing_and_a_provider_turned_off_stays_off(setup, pool):
    c, f = setup(), _fetcher(_metadata((EID_7_1, _cert_body())))
    first = _run(c, pool, f).get("record_provider")
    assert first
    with pool.tx(readonly=True) as tx:
        n = tx.val("SELECT count(*) FROM oap.audit_events")
    assert _run(c, pool, f).get("record_provider") is None
    with pool.tx(readonly=True) as tx:
        assert tx.val("SELECT count(*) FROM oap.audit_events") == n
    with pool.tx() as tx:                                         # a site administrator turned it off
        tx.run("UPDATE oap.idps SET enabled = false WHERE id = :i", i=first)
    assert _run(c, pool, f).get("record_provider") is None
    assert [r["enabled"] for r in _providers(pool)] == [False]


@pytest.mark.parametrize("case", ["other certificate", "text-form fingerprint", "provider not in the metadata",
                                  "unreadable metadata", "no address", "record names no provider"])
def test_nothing_is_turned_on_or_kept_when_anything_is_wrong(setup, pool, logs, case):
    import hashlib
    body = _cert_body()
    meta, rec, url = _metadata((EID_7_1, body)), _record(), URL
    if case == "other certificate":
        meta = _metadata((EID_7_1, OTHER_CERT))
    elif case == "text-form fingerprint":
        rec = _record(fingerprint=hashlib.sha256(body.encode()).hexdigest())
    elif case == "provider not in the metadata":
        meta = _metadata((OTHER_EID, body))
    elif case == "no address":
        url = ""
    elif case == "record names no provider":
        rec = dict(rec, provider={})
    fetcher = _broken if case == "unreadable metadata" else _fetcher(meta)
    done = _run(setup(rec, url), pool, fetcher)
    assert done.get("record_provider") is None and _providers(pool) == []
    with pool.tx(readonly=True) as tx:
        assert not tx.val("SELECT 1 FROM oap.idp_sources")
        assert not tx.val("SELECT 1 FROM oap.site_config WHERE name = :n", n=DONE)
    assert "no sign-in provider was turned on at start" in logs.text
    assert FP_7_1 not in logs.text and body[:40] not in logs.text           # the reason shows no value


# D.4712 (#103 R95 v41; John Jones, 2026-12-09 9:47 PM CST: "MFA is controlled in OpenSocial and the customer can and
# should determine if they want MFA or not. That is not an enforcement you can dictate."): this test case was a refusal case
# above ("multi-factor values not listed"); it is now this test.
def test_a_provider_with_no_multi_factor_values_listed_is_turned_on(setup, pool):
    done = _run(setup(_record(mfa=False)), pool, _fetcher(_metadata((EID_7_1, _cert_body()))))
    assert done.get("record_provider") and [(r["entityid"], r["enabled"]) for r in _providers(pool)] == [(EID_7_1, True)]


def test_a_failed_start_is_tried_again_and_a_later_good_one_turns_it_on(setup, pool):
    c = setup()
    assert _run(c, pool, _broken).get("record_provider") is None
    assert _run(c, pool, _fetcher(_metadata((EID_7_1, _cert_body())))).get("record_provider")


def test_a_provider_row_kept_from_before_must_hold_the_confirmed_certificate_too(setup, pool, logs):
    """A provider of that identifier already there, made by hand with another certificate, keeps its certificate (F-001);
    so it isn't turned on, and the start's whole change rolls back."""
    with pool.tx() as tx:
        iid = tx.val("INSERT INTO oap.idps (name, entityid, enabled) VALUES ('by hand', :e, false) RETURNING id", e=EID_7_1)
        tx.run("INSERT INTO oap.idp_certs (idp_id, purpose, x509, sha256) VALUES (:i, 0, :x, 'x')", i=iid, x=OTHER_CERT)
    done = _run(setup(), pool, _fetcher(_metadata((EID_7_1, _cert_body()))))
    assert done.get("record_provider") is None and [r["enabled"] for r in _providers(pool)] == [False]
    with pool.tx(readonly=True) as tx:
        assert not tx.val("SELECT 1 FROM oap.idp_sources")
    assert "is not the one the record's check confirmed" in logs.text


def test_nothing_else_is_opened(setup, pool, cfg):
    """No setting, key or account changes beyond what the start already did without the step, and the write lock is as it
    was: the step writes only the provider, its source, the first-sign-in name and its own flag."""
    with pool.tx(readonly=True) as tx:
        before = {r["name"]: r["value"] for r in tx.all("SELECT name, value FROM oap.site_config")}
        users = tx.val("SELECT count(*) FROM oap.users")
        keys = tx.val("SELECT count(*) FROM oap.api_keys")
        last = tx.val("SELECT COALESCE(max(id), 0) FROM oap.audit_events")
    locked = writelock.is_locked(pool, cfg)
    c = setup()
    assert start.record_provider(pool, c, _record(), fetcher=_fetcher(_metadata((EID_7_1, _cert_body()))))
    with pool.tx(readonly=True) as tx:
        after = {r["name"]: r["value"] for r in tx.all("SELECT name, value FROM oap.site_config")}
        changed = {k for k in set(before) | set(after) if before.get(k) != after.get(k)}
        assert changed == {DONE, binding.FIRST}, changed
        assert tx.val("SELECT count(*) FROM oap.users") == users and tx.val("SELECT count(*) FROM oap.api_keys") == keys
        cats = sorted({(r["category"], r["target"]) for r in
                       tx.all("SELECT category, target FROM oap.audit_events WHERE id > :i", i=last)})
    assert writelock.is_locked(pool, cfg) == locked
    allowed = {("config.update", "idp_source"), ("config.update", "idp_source.refresh"), ("config.update", "idp.enabled"),
               ("idp.check", "idp"), ("auth.binding", "first-provider"),
               ("config.update", "idp.trust")}      # 3.0.1 F-019: the refresh records the provider's trusted values
    assert set(cats) <= allowed, cats
