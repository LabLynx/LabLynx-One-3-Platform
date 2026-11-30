# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The platform's own XML readers refuse a document type declaration in any encoding.

Identity-provider metadata and an S3 store's listings come from outside the platform. A document type declaration is
where entities are declared, and nested entities can grow a small document into a very large one. Each reader refuses
the declaration as the parser reads the document, so a document in UTF-16 is refused like one in UTF-8. An ordinary
document in either encoding reads as before."""
import pytest

from oap import xmlsafe
from oap.files import s3 as s3mod
from oap.people import idp_refresh

MD = ('<?xml version="1.0" encoding="%s"?>%s<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
      'entityID="https://idp.example.org/%s"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
      '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/>'
      '</md:IDPSSODescriptor></md:EntityDescriptor>')
DTD = '<!DOCTYPE md:EntityDescriptor [<!ENTITY a "boom">]>'
LAUGHS = ('<!DOCTYPE r [<!ENTITY a "aaaaaaaaaa">' +
          "".join('<!ENTITY %s "%s">' % (chr(98 + i), ("&%s;" % chr(97 + i)) * 10) for i in range(6)) + ']>')

SHA = "ab" * 32
LISTING = ('<?xml version="1.0" encoding="%s"?>%s<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
           '<IsTruncated>false</IsTruncated><Contents><Key>t/' + SHA[:2] + '/%s</Key>'
           '<LastModified>2026-11-17T10:00:00Z</LastModified></Contents></ListBucketResult>')


@pytest.mark.parametrize("enc", ["utf-8", "utf-16"])
def test_ordinary_metadata_still_reads(enc):
    got = idp_refresh.parse((MD % (enc.upper(), "", "x")).encode(enc))
    assert [g["entityid"] for g in got] == ["https://idp.example.org/x"]


@pytest.mark.parametrize("enc", ["utf-8", "utf-16", "utf-16-le", "utf-16-be"])
def test_metadata_with_a_document_type_is_refused_in_any_encoding(enc):
    for dtd, ref in ((DTD, "&a;"), (LAUGHS, "&g;")):
        body = (MD % ("UTF-16" if enc.startswith("utf-16") else "UTF-8", dtd, ref)).encode(enc)
        if enc in ("utf-16-le", "utf-16-be"):
            body = ("﻿" + (MD % ("UTF-16", dtd, ref))).encode(enc)
        with pytest.raises(idp_refresh.RefreshError, match="document type"):
            idp_refresh.parse(body)


class _Listing(s3mod.S3Store):
    def __init__(self, body):
        super().__init__("http://s3.example.invalid", "b", "us-east-1", "k", "s", prefix="t/")
        self.body = body

    def _request(self, method, key=None, query=None, **_kw):
        assert method == "GET"
        return 200, self.body


@pytest.mark.parametrize("enc", ["utf-8", "utf-16"])
def test_an_ordinary_listing_still_reads(enc):
    got = list(_Listing((LISTING % (enc.upper(), "", SHA)).encode(enc)).blobs())
    assert [s for s, _age in got] == [bytes.fromhex(SHA)]


@pytest.mark.parametrize("enc", ["utf-8", "utf-16"])
def test_a_listing_with_a_document_type_is_refused_in_any_encoding(enc):
    body = (LISTING % (enc.upper(), LAUGHS, SHA[:-2] + "&g;")).encode(enc)
    with pytest.raises(s3mod.S3Error, match="document type"):
        list(_Listing(body).blobs())


def test_the_shared_reader_refuses_and_reads():
    with pytest.raises(xmlsafe.DTDRefused):
        xmlsafe.refuse_dtd(('<?xml version="1.0" encoding="UTF-16"?>' + LAUGHS + "<r>&g;</r>").encode("utf-16"))
    assert xmlsafe.fromstring("<r>ok</r>".encode("utf-16")).text == "ok"
