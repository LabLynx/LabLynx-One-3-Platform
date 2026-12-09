# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Security code review of released 3.0.1, F-019: every change to what an identity provider is trusted with (its
certificates and its sign-in and sign-out addresses) is in the audit log with the old and the new values: the
certificates' SHA-256 fingerprints and the addresses. Creating, changing, deleting and a metadata refresh each record
one row (target idp.trust). Each test fails on the code before this change, which recorded names and totals only."""
import base64
import hashlib
import os
import sys

import pytest
from cryptography.hazmat.primitives import serialization

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oap import start  # noqa: E402
from oap.auth import xmldsig  # noqa: E402
from oap.people import idp_refresh  # noqa: E402
from saml_idp_local import make_keypair  # noqa: E402

EID = "https://trust.f019.test/idp"
SRC = "https://trust.f019.test/md"
NS = 'xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"'


def _b64(cert):
    return base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii")


def _fp(b64):
    return hashlib.sha256(base64.b64decode(b64)).hexdigest()


@pytest.fixture(scope="module")
def keys():
    return {n: make_keypair("F-019 " + n) for n in ("one", "two", "md")}


def _rows(pool, idp_id=None):
    with pool.tx(readonly=True) as tx:
        rows = tx.all("SELECT detail FROM oap.audit_events WHERE target = 'idp.trust' ORDER BY id")
    return [r["detail"] for r in rows if idp_id is None or r["detail"].get("idp_id") == idp_id]


def _clean(pool):
    with pool.tx() as tx:
        tx.run("DELETE FROM oap.idps WHERE entityid = :e", e=EID)
        tx.run("DELETE FROM oap.idp_sources WHERE url = :u", u=SRC)


def test_f019_create_change_and_delete_record_old_and_new_fingerprints_and_addresses(client, pool, world, keys):
    h = world.h("sys")
    one, two = _b64(keys["one"][1]), _b64(keys["two"][1])
    try:
        r = client.post("/api/v2/idps", headers=h, json={
            "name": "F-019", "entityid": EID, "enabled": False, "certs": [one],
            "endpoints": [{"location": "https://trust.f019.test/sso", "binding": "HTTP-Redirect"}]})
        assert r.status_code == 201, r.text
        iid = int(r.headers["location"].rsplit("/", 1)[-1])
        made = _rows(pool, iid)
        assert len(made) == 1 and made[0]["op"] == "create" and made[0]["old"] is None, made
        assert made[0]["new"]["entityid"] == EID
        assert [c["sha256"] for c in made[0]["new"]["certs"]] == [_fp(one)]
        assert [e["location"] for e in made[0]["new"]["endpoints"]] == ["https://trust.f019.test/sso"]

        r = client.patch("/api/v2/idps/%d" % iid, headers=h, json={
            "certs": [two], "endpoints": [{"location": "https://trust.f019.test/sso2", "binding": "HTTP-POST",
                                           "is_slo": True}]})
        assert r.status_code == 200, r.text
        changed = _rows(pool, iid)[1]
        assert changed["op"] == "change"
        assert [c["sha256"] for c in changed["old"]["certs"]] == [_fp(one)]
        assert [c["sha256"] for c in changed["new"]["certs"]] == [_fp(two)]
        assert changed["old"]["endpoints"][0]["location"] == "https://trust.f019.test/sso"
        assert changed["new"]["endpoints"] == [{"slo": True, "binding": "HTTP-POST",
                                                "location": "https://trust.f019.test/sso2"}]

        r = client.patch("/api/v2/idps/%d" % iid, headers=h, json={"name": "F-019 renamed"})
        assert r.status_code == 200 and len(_rows(pool, iid)) == 2      # nothing it is trusted with changed: no row

        assert client.delete("/api/v2/idps/%d" % iid, headers=h).status_code == 204
        gone = _rows(pool, iid)[2]
        assert gone["op"] == "delete" and gone["new"] is None
        assert [c["sha256"] for c in gone["old"]["certs"]] == [_fp(two)]
    finally:
        _clean(pool)


def _metadata(cert_b64, sso):
    return ('<md:EntityDescriptor %s ID="_md1" entityID="%s"><md:IDPSSODescriptor '
            'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing">'
            '<ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo>'
            '</md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" '
            'Location="%s"/></md:IDPSSODescriptor></md:EntityDescriptor>' % (NS, EID, cert_b64, sso))


def test_f019_a_metadata_refresh_records_each_providers_old_and_new_values(pool, world, keys):
    md_key, md_cert = keys["md"]
    one, two = _b64(keys["one"][1]), _b64(keys["two"][1])

    def refresh(cert, sso):
        data = xmldsig.sign(_metadata(cert, sso), "_md1", md_key, md_cert).encode("utf-8")
        return idp_refresh.refresh(pool, start.SYSTEM, sid, fetcher=lambda _u, allow_http=False: data)

    try:
        with pool.tx() as tx:
            sid = tx.val("INSERT INTO oap.idp_sources (url, auto_refresh, signing_cert) VALUES (:u, true, :c) "
                         "RETURNING id", u=SRC, c=_b64(md_cert))
        before = len(_rows(pool))
        refresh(one, "https://trust.f019.test/sso")
        added = _rows(pool)[before:]
        assert len(added) == 1 and added[0]["op"] == "refresh" and added[0]["old"] is None, added
        assert added[0]["source_id"] == sid
        assert {c["sha256"] for c in added[0]["new"]["certs"]} == {_fp(one)}
        refresh(two, "https://trust.f019.test/sso2")
        rotated = _rows(pool)[before + 1:]
        assert len(rotated) == 1, rotated
        assert {c["sha256"] for c in rotated[0]["old"]["certs"]} == {_fp(one)}
        assert {c["sha256"] for c in rotated[0]["new"]["certs"]} == {_fp(two)}
        assert [e["location"] for e in rotated[0]["old"]["endpoints"]] == ["https://trust.f019.test/sso"]
        assert [e["location"] for e in rotated[0]["new"]["endpoints"]] == ["https://trust.f019.test/sso2"]
        refresh(two, "https://trust.f019.test/sso2")
        assert len(_rows(pool)) == before + 2                 # the same values again: no row
    finally:
        _clean(pool)
