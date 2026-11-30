# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Security code review of the 0.3.0 test copy (run 36039987), F-001's remainder: a metadata source may name the
certificate its metadata is signed with, a refresh verifies the document's own XML signature with it and refuses an
unsigned or invalid document, and a source with no certificate never replaces a provider's certificates.
The refusal and the kept-certificate tests fail on the code before migration 0024."""
import base64
import os
import sys

import pytest
from cryptography.hazmat.primitives import serialization

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap import errors, start  # noqa: E402
from oap.auth import xmldsig  # noqa: E402
from oap.people import idp_refresh  # noqa: E402
from saml_idp_local import make_keypair  # noqa: E402

NS = 'xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"'
EID = "https://sig.f001.test/idp"


def _b64(cert):
    return base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii")


def _metadata(idp_cert_b64, sso):
    return ('<md:EntityDescriptor %s ID="_md1" entityID="%s"><md:IDPSSODescriptor '
            'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing">'
            '<ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo>'
            '</md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" '
            'Location="%s"/></md:IDPSSODescriptor></md:EntityDescriptor>' % (NS, EID, idp_cert_b64, sso))


def _signed(text, key, cert):
    return xmldsig.sign(text, "_md1", key, cert).encode("utf-8")


@pytest.fixture(scope="module")
def keys():
    md_key, md_cert = make_keypair("F-001 metadata signer")
    other_key, other_cert = make_keypair("F-001 someone else")
    _k1, idp_old = make_keypair("F-001 provider, before")
    _k2, idp_new = make_keypair("F-001 provider, after")
    return {"md": (md_key, md_cert), "other": (other_key, other_cert), "old": _b64(idp_old), "new": _b64(idp_new)}


def _source(tx, cert=None):
    return tx.val("INSERT INTO oap.idp_sources (url, auto_refresh, signing_cert) VALUES ('https://sig.f001.test/md', "
                  "true, :c) RETURNING id", c=cert)


def _state(pool):
    with pool.tx(readonly=True) as tx:
        r = tx.one("SELECT id FROM oap.idps WHERE entityid = :e", e=EID)
        if r is None:
            return None, [], []
        certs = sorted(x["x509"] for x in tx.all("SELECT x509 FROM oap.idp_certs WHERE idp_id = :i", i=r["id"]))
        eps = [x["location"] for x in tx.all("SELECT location FROM oap.idp_endpoints WHERE idp_id = :i", i=r["id"])]
        return r["id"], certs, eps


def _clean(pool):
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.idps WHERE entityid = :e", e=EID)
        tx.run("DELETE FROM oap.idp_sources WHERE url = 'https://sig.f001.test/md'")


def _refresh(pool, sid, data):
    return idp_refresh.refresh(pool, start.SYSTEM, sid, fetcher=lambda _u, allow_http=False: data)


def test_f001_a_source_with_a_certificate_takes_only_metadata_signed_with_it(pool, world, keys):
    md_key, md_cert = keys["md"]
    try:
        with pool.tx() as tx:
            sid = _source(tx, _b64(md_cert))
        src, counts = _refresh(pool, sid, _signed(_metadata(keys["old"], "https://sig.f001.test/sso"), md_key, md_cert))
        assert counts["verified"] == 1 and counts["added_disabled"] == 1, counts
        assert src["signing_cert_sha256"] == idp_refresh.fingerprint(_b64(md_cert))
        _i, certs, _eps = _state(pool)
        # a signed rotation is adopted
        _src, counts = _refresh(pool, sid, _signed(_metadata(keys["new"], "https://sig.f001.test/sso2"), md_key, md_cert))
        assert counts["verified"] == 1 and counts["updated"] == 1, counts
        _i, certs, eps = _state(pool)
        assert certs == [keys["new"], keys["new"]] or certs == [keys["new"]], certs
        assert eps == ["https://sig.f001.test/sso2"]
    finally:
        _clean(pool)


@pytest.mark.parametrize("how", ["unsigned", "another key", "changed after signing"])
def test_f001_a_source_with_a_certificate_refuses_unsigned_or_invalid_metadata(pool, world, keys, how):
    md_key, md_cert = keys["md"]
    try:
        with pool.tx() as tx:
            sid = _source(tx, _b64(md_cert))
        _refresh(pool, sid, _signed(_metadata(keys["old"], "https://sig.f001.test/sso"), md_key, md_cert))
        before = _state(pool)
        with pool.tx(readonly=True) as tx:
            fetched = tx.val("SELECT last_fetched_at FROM oap.idp_sources WHERE id = :i", i=sid)
        evil = _metadata(keys["new"], "https://evil.f001.test/sso")
        if how == "unsigned":
            data = evil.encode()
        elif how == "another key":
            data = _signed(evil, *keys["other"])
        else:
            data = _signed(_metadata(keys["new"], "https://sig.f001.test/sso"), md_key, md_cert).replace(
                b"https://sig.f001.test/sso", b"https://evil.f001.test/sso")
        with pytest.raises(errors.OAPError) as ex:
            _refresh(pool, sid, data)
        assert ex.value.status == 502 and "refused" in str(ex.value.message), ex.value.message
        assert _state(pool) == before                                     # nothing changed
        with pool.tx(readonly=True) as tx:
            assert tx.val("SELECT last_fetched_at FROM oap.idp_sources WHERE id = :i", i=sid) == fetched
    finally:
        _clean(pool)


def test_f001_a_source_with_no_certificate_never_replaces_a_providers_certificates(pool, world, keys, logs):
    try:
        with pool.tx() as tx:
            sid = _source(tx)
        _src, counts = _refresh(pool, sid, _metadata(keys["old"], "https://sig.f001.test/sso").encode())
        assert counts["verified"] == 0 and counts["added_disabled"] == 1, counts
        _i, certs, _eps = _state(pool)
        assert keys["old"] in certs                                       # first sight: recorded, provider disabled
        _src, counts = _refresh(pool, sid, _metadata(keys["new"], "https://sig.f001.test/sso2").encode())
        assert counts["certificates_kept_unverified"] == 1, counts
        _i, certs, eps = _state(pool)
        assert keys["new"] not in certs and keys["old"] in certs, certs   # kept, never adopted
        assert eps == ["https://sig.f001.test/sso"]                        # its endpoints are kept too (round 2, F-009)
        assert "kept the recorded ones" in logs.text
        # the same document again changes nothing and logs nothing new
        _src, counts = _refresh(pool, sid, _metadata(keys["old"], "https://sig.f001.test/sso").encode())
        assert counts["certificates_kept_unverified"] == 0 and counts["endpoints_kept_unverified"] == 0, counts
    finally:
        _clean(pool)


def test_f001_the_api_sets_shows_and_clears_a_sources_signing_certificate(client, pool, world, keys):
    h = world.h("sys")
    _md_key, md_cert = keys["md"]
    pem = md_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    try:
        assert client.post("/api/v2/idps_sources", json={"url": "https://sig.f001.test/md", "signing_cert": "nope"},
                           headers=h).status_code == 400
        r = client.post("/api/v2/idps_sources", json={"url": "https://sig.f001.test/md", "signing_cert": pem}, headers=h)
        assert r.status_code == 201, r.text
        sid = int(r.headers["location"].rsplit("/", 1)[-1])
        fp = idp_refresh.fingerprint(_b64(md_cert))
        row = [s for s in client.get("/api/v2/idps_sources", headers=h).json() if s["id"] == sid][0]
        assert row["signing_cert_sha256"] == fp and "signing_cert" not in row
        assert client.patch("/api/v2/idps_sources/%d" % sid, json={"signing_cert": pem},
                            headers=world.h("admin")).status_code == 403
        r = client.patch("/api/v2/idps_sources/%d" % sid, json={"signing_cert": ""}, headers=h)
        assert r.status_code == 200 and r.json()["signing_cert_sha256"] is None, r.text
        r = client.patch("/api/v2/idps_sources/%d" % sid, json={"signing_cert": _b64(md_cert)}, headers=h)
        assert r.json()["signing_cert_sha256"] == fp
        with pool.tx(readonly=True) as tx:
            targets = [a["target"] for a in tx.all("SELECT target FROM oap.audit_events WHERE target LIKE 'idp_source%' "
                                                   "ORDER BY id")]
        assert targets.count("idp_source.signing_cert") == 2, targets
    finally:
        _clean(pool)
