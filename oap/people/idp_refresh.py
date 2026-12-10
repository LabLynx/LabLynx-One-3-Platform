# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Identity-provider metadata refresh (a metadata source's action=refresh, and the daily idp-refresh
job).

A source (oap.idp_sources) is the https address of SAML 2.0 metadata: one EntityDescriptor or an
EntitiesDescriptor holding many. Refreshing fetches it (outside any transaction), reads every
identity provider in it (IDPSSODescriptor: the signing and encryption certificates, the single
sign-on and single logout endpoints for the HTTP-Redirect and HTTP-POST bindings), and then, in one
transaction:
  * a provider this source added (oap.idps.source_id is this source) gets the certificates and endpoints the
    metadata names now (its name, attributes and enabled switch are the sysadmin's and stay as they are);
  * a provider with the same entityID that a sysadmin made by hand, or that another source added, is left
    exactly as it is and counted as kept: a metadata source never replaces the signing certificates of a
    provider it does not own (security code review of the 0.3.0 test copy, F-001);
  * a provider LabLynx OAP does not know is added DISABLED, tied to the source, named from the
    metadata: a sysadmin turns it on, so a federation's metadata never opens sign-in by
    itself;
  * last_fetched_at moves on and one audit row records the counts.
A document type declaration is refused (no entity tricks), a document over 10 MB is refused, and
only https endpoints are kept. An address inside the server's own network is never fetched (oap/outbound.py).

THE METADATA'S OWN SIGNATURE (security code review of the 0.3.0 test copy, F-001). A source may name the certificate
its metadata is signed with (oap.idp_sources.signing_cert, migration 0024). Then the document's enveloped XML signature
on its document element is verified with that certificate alone (auth/xmldsig.py: exclusive canonicalization, SHA-256
or stronger, the key never taken from the document), and a document that is unsigned or does not verify is refused:
nothing is changed, and the refusal names the source. A verified document is applied as above.
A source with NO signing certificate is read the safe way: its document cannot be verified, so a provider of this
source that already has certificates KEEPS them (a changed certificate is logged and counted, never adopted), while
its endpoints are treated the same way: a provider that already has sign-in and logout endpoints keeps them (a
changed endpoint is logged and counted, never adopted), so an unverified document cannot move where people are sent to
sign in (round 2, F-009). A provider seen for the first time is added disabled with the document's certificates:
nothing signs in through it until a sysadmin turns it on (or, at first start, the installer's own metadata address
names exactly one provider, start.py).
"""
import base64
import binascii
import hashlib
import logging
import re
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from .. import errors, outbound, timefmt, xmlsafe
from ..audit import writer as audit
from ..auth import xmldsig

log = logging.getLogger("oap.idp_refresh")

MD = "{urn:oasis:names:tc:SAML:2.0:metadata}"
DS = "{http://www.w3.org/2000/09/xmldsig#}"
MDUI = "{urn:oasis:names:tc:SAML:metadata:ui}"
from ..auth.saml import BINDING_CODES as BINDINGS   # 1 HTTP-Redirect, 0 HTTP-POST, as 2.x stores them
MAX_BYTES = 10 * 1024 * 1024
TIMEOUT = 30


class RefreshError(Exception):
    pass


def fetch(url, allow_http=False, timeout=TIMEOUT):
    from .. import connections
    try:
        connections.require("sign-in-metadata", url.startswith("https://"), "a metadata source must be an https address.")
    except connections.ConnectionRefused as ex:
        raise RefreshError(str(ex)) from None
    if not (url.startswith("https://") or (allow_http and url.startswith("http://"))):
        raise RefreshError("A metadata source is an https address.")
    req = urllib.request.Request(url, headers={"Accept": "application/samlmetadata+xml, application/xml",
                                               "User-Agent": "LabLynx_OAP"})
    try:
        # an address inside the server's own network is refused, on every redirect too
        with outbound.urlopen(req, timeout=timeout, https_only=not allow_http) as r:
            data = r.read(MAX_BYTES + 1)
    except outbound.Refused as ex:
        raise RefreshError("The metadata source was not fetched. %s" % ex.why)
    except urllib.error.HTTPError as ex:
        raise RefreshError("The metadata source answered %d." % ex.code)
    except (urllib.error.URLError, OSError) as ex:
        raise RefreshError("The metadata source could not be reached (%s)." % type(ex).__name__)
    if len(data) > MAX_BYTES:
        raise RefreshError("The metadata is larger than 10 MB.")
    return data


def _pem_body(text):
    return "".join((text or "").split())


def parse(data):
    """[{entityid, name, certs: [(purpose, base64)], endpoints: [(is_slo, binding, location)]}]"""
    try:
        root = xmlsafe.fromstring(data)       # refused by the parser, in any encoding
    except xmlsafe.DTDRefused:
        raise RefreshError("The metadata carries a document type declaration: refused.")
    except ET.ParseError:
        raise RefreshError("The metadata is not well-formed XML.")
    if root.tag == MD + "EntityDescriptor":
        entities = [root]
    elif root.tag == MD + "EntitiesDescriptor":
        entities = list(root.iter(MD + "EntityDescriptor"))
    else:
        raise RefreshError("The document is not SAML 2.0 metadata.")
    out = []
    for e in entities:
        idp = e.find(MD + "IDPSSODescriptor")
        eid = (e.get("entityID") or "").strip()
        if idp is None or not eid:
            continue
        certs = []
        for kd in idp.findall(MD + "KeyDescriptor"):
            use = kd.get("use")
            for x in kd.iter(DS + "X509Certificate"):
                body = _pem_body(x.text)
                if body:
                    purposes = (0, 1) if use is None else ((1,) if use == "encryption" else (0,))
                    certs += [(p, body) for p in purposes]
        endpoints = []
        for tag, slo in (("SingleSignOnService", False), ("SingleLogoutService", True)):
            for s in idp.findall(MD + tag):
                b, loc = BINDINGS.get(s.get("Binding") or ""), (s.get("Location") or "").strip()
                if b is not None and loc.startswith("https://"):
                    endpoints.append((slo, b, loc))
        name = None
        for dn in idp.iter(MDUI + "DisplayName"):
            name = (dn.text or "").strip() or name
            if dn.get("{http://www.w3.org/XML/1998/namespace}lang") == "en":
                break
        if not name:
            org = e.find(MD + "Organization/" + MD + "OrganizationDisplayName")
            name = (org.text or "").strip() if org is not None else None
        out.append({"entityid": eid, "name": (name or eid)[:255], "certs": sorted(set(certs)), "endpoints": endpoints})
    if not out:
        raise RefreshError("The metadata names no identity provider.")
    return out


def signing_cert(text):
    """A source's signing certificate as base64 DER (how oap.idp_certs holds one), from PEM or bare base64; '' clears it.
    Raises RefreshError when the text is not an X.509 certificate."""
    text = (text or "").strip()
    if not text:
        return ""
    try:
        cert = xmldsig.load_cert(text)
    except (ValueError, TypeError):
        raise RefreshError("The signing certificate is not an X.509 certificate in PEM or base64.") from None
    from cryptography.hazmat.primitives import serialization
    return base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii")


def fingerprint(cert):
    """A certificate's fingerprint: the SHA-256 of its DER bytes, as 64 lowercase hex characters, or None when there is no
    certificate or the text is not base64.

    This is the platform's ONE fingerprint form (work list D.4601), the usual meaning of "certificate fingerprint" and the
    one `openssl x509 -fingerprint -sha256` prints (without its colons). It is what a setup record's provider check holds
    (#103 R93 (3), setup_record.py), what a provider-replacement grant names (api/lockgate.py) and what a metadata source's
    signing certificate is shown by. It takes the certificate as PEM text or as bare base64 DER (how metadata and
    oap.idp_certs hold one); whitespace and line breaks don't change it."""
    text = str(cert or "")
    if "-----BEGIN" in text:
        text = re.sub(r"-----(BEGIN|END)[^-]*-----", "", text)
    text = "".join(text.split())
    if not text:
        return None
    try:
        der = base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error):
        return None
    return hashlib.sha256(der).hexdigest() if der else None


def _cert_fp(x509):
    """The SHA-256 of a stored certificate (PEM or base64 DER) over its DER bytes, as a person compares it."""
    text = "".join(line for line in str(x509 or "").splitlines() if "-----" not in line)
    try:
        return hashlib.sha256(base64.b64decode("".join(text.split()), validate=True)).hexdigest()
    except ValueError:
        return hashlib.sha256("".join(text.split()).encode()).hexdigest()


def trust_values(tx, idp_id):
    """3.0.1 F-019: what a provider is trusted with, as the audit log records it: its entityid, its certificates'
    fingerprints and its sign-in and sign-out addresses (never a certificate itself). None when it does not exist."""
    entityid = tx.val("SELECT entityid FROM oap.idps WHERE id = :i", i=idp_id)
    if entityid is None:
        return None
    certs = sorted(({"purpose": "encryption" if r["purpose"] == 1 else "signing", "sha256": _cert_fp(r["x509"])}
                    for r in tx.all("SELECT purpose, x509 FROM oap.idp_certs WHERE idp_id = :i", i=idp_id)),
                   key=lambda c: (c["purpose"], c["sha256"]))
    ends = sorted(({"slo": bool(r["is_slo"]), "binding": "HTTP-Redirect" if r["binding"] == 1 else "HTTP-POST",
                    "location": r["location"]}
                   for r in tx.all("SELECT is_slo, binding, location FROM oap.idp_endpoints WHERE idp_id = :i", i=idp_id)),
                  key=lambda e: (e["slo"], e["binding"], e["location"]))
    return {"entityid": entityid, "certs": certs, "endpoints": ends}


def audit_trust(tx, actor, idp_id, before, op, **detail):
    """One audit row (target idp.trust) with the old and new values when what the provider is trusted with changed:
    created, changed by hand, refreshed from metadata or deleted (3.0.1 F-019). Nothing when nothing changed."""
    after = trust_values(tx, idp_id)
    if after == before:
        return
    audit.write(tx, actor, "config.update", target="idp.trust",
                detail=dict(detail, idp_id=idp_id, op=op, old=before, new=after))


def verify(data, cert_body):
    """Verify the metadata document's own enveloped signature with the source's certificate (F-001). Raises
    RefreshError when it is unsigned or does not verify."""
    try:
        root = xmldsig.parse(data, max_bytes=MAX_BYTES)
        if xmldsig.signature_of(root) is None:
            raise RefreshError("The metadata is not signed, and this source names a signing certificate: refused. "
                               "Nothing was changed.")
        xmldsig.verify(root, [xmldsig.load_cert(cert_body)])
    except xmldsig.SignatureError as ex:
        raise RefreshError("The metadata's signature does not verify with this source's signing certificate (%s): "
                           "refused. Nothing was changed." % ex) from None
    except xmldsig.XMLError as ex:
        raise RefreshError("The metadata could not be read to verify its signature (%s): refused." % ex) from None
    except ValueError:
        raise RefreshError("This source's signing certificate could not be read: refused.") from None


def apply(tx, actor, source_id, providers, verified=False, checked_only=False):
    """Writes what parse() read; returns the counts. Runs in the caller's transaction. `verified` says the document's
    signature was verified with the source's certificate; without it, a provider that has certificates keeps them."""
    added = updated = kept = certs_kept = endpoints_kept = 0
    for pv in providers:
        row = tx.one("SELECT id, source_id FROM oap.idps WHERE entityid = :e FOR UPDATE", e=pv["entityid"])
        if row is not None and row["source_id"] != source_id:
            kept += 1                     # made by hand or by another source: never this source's to change (F-001)
            continue
        if row is not None and checked_only:
            # #103 R93 (3): on an installation with a setup record, a refresh that brings an enabled provider values
            # nobody checked is refused whole, and the current values stay in use.
            cur = tx.one("SELECT enabled FROM oap.idps WHERE id = :i", i=row["id"])
            certs_now = sorted((r["purpose"], r["x509"]) for r in
                               tx.all("SELECT purpose, x509 FROM oap.idp_certs WHERE idp_id = :i", i=row["id"]))
            ends_now = sorted((r["is_slo"], r["binding"], r["location"]) for r in
                              tx.all("SELECT is_slo, binding, location FROM oap.idp_endpoints WHERE idp_id = :i",
                                     i=row["id"]))
            if cur["enabled"] and (certs_now != sorted(pv["certs"] or []) or ends_now != sorted(pv["endpoints"] or [])):
                raise errors.forbidden("The metadata names values for %s that haven't been checked; the refresh is "
                                       "refused and the current values stay in use (#103 R93 (3))." % pv["entityid"])
        before = None if row is None else trust_values(tx, row["id"])
        if row is None:
            idp_id = tx.val("INSERT INTO oap.idps (name, entityid, enabled, source_id) VALUES (:n, :e, false, :s) "
                            "RETURNING id", n=pv["name"], e=pv["entityid"], s=source_id)
            added += 1
        else:
            idp_id = row["id"]
            tx.run("UPDATE oap.idps SET modified_at = now() WHERE id = :i", i=idp_id)
            updated += 1
        if row is not None and not verified:
            have = sorted((r["purpose"], r["x509"]) for r in
                          tx.all("SELECT purpose, x509 FROM oap.idp_certs WHERE idp_id = :i", i=idp_id))
            if have:
                if have != sorted(pv["certs"]):
                    # an unverified document never replaces a provider's certificates (F-001)
                    certs_kept += 1
                    log.warning("metadata source %s names other certificates for %s; kept the recorded ones, because "
                                "the source has no signing certificate to verify its metadata with",
                                source_id, pv["entityid"])
                pv = dict(pv, certs=None)
            have = sorted((r["is_slo"], r["binding"], r["location"]) for r in
                          tx.all("SELECT is_slo, binding, location FROM oap.idp_endpoints WHERE idp_id = :i", i=idp_id))
            if have:
                if have != sorted(pv["endpoints"]):
                    # nor its sign-in and logout endpoints (round 2, F-009)
                    endpoints_kept += 1
                    log.warning("metadata source %s names other endpoints for %s; kept the recorded ones, because "
                                "the source has no signing certificate to verify its metadata with",
                                source_id, pv["entityid"])
                pv = dict(pv, endpoints=None)
        if pv["certs"] is not None:
            tx.run("DELETE FROM oap.idp_certs WHERE idp_id = :i", i=idp_id)
        for purpose, body in pv["certs"] or ():
            tx.run("INSERT INTO oap.idp_certs (idp_id, purpose, x509, sha256) VALUES (:i, :p, :x, :h) "
                   "ON CONFLICT DO NOTHING", i=idp_id, p=purpose, x=body, h=hashlib.sha256(body.encode()).hexdigest())
        if pv["endpoints"] is not None:
            tx.run("DELETE FROM oap.idp_endpoints WHERE idp_id = :i", i=idp_id)
        for is_slo, binding, loc in pv["endpoints"] or ():
            tx.run("INSERT INTO oap.idp_endpoints (idp_id, is_slo, binding, location) VALUES (:i, :s, :b, :l)",
                   i=idp_id, s=is_slo, b=binding, l=loc)
        audit_trust(tx, actor, idp_id, before, "refresh", source_id=source_id)      # 3.0.1 F-019
    tx.run("UPDATE oap.idp_sources SET last_fetched_at = now() WHERE id = :i", i=source_id)
    counts = {"providers": len(providers), "added_disabled": added, "updated": updated, "kept_not_this_source": kept,
              "verified": 1 if verified else 0, "certificates_kept_unverified": certs_kept,
              "endpoints_kept_unverified": endpoints_kept}
    audit.write(tx, actor, "config.update", target="idp_source.refresh", detail=dict(counts, source_id=source_id))
    return counts


def refresh(pool, actor, source_id, allow_http=False, fetcher=None, checked_only=False):
    """Fetch outside a transaction, then apply in one. Returns (source shape, counts)."""
    with pool.tx(readonly=True) as tx:
        src = tx.one("SELECT * FROM oap.idp_sources WHERE id = :i", i=source_id)
    if src is None:
        raise errors.not_found()
    cert = src.get("signing_cert") or ""
    try:
        data = (fetcher or fetch)(src["url"], allow_http=allow_http)
        if cert:
            verify(data, cert)
        providers = parse(data)
    except RefreshError as ex:
        log.error("metadata source %s was not applied: %s", source_id, ex)
        raise errors.OAPError(502, str(ex))
    with pool.tx() as tx:
        counts = apply(tx, actor, source_id, providers, verified=bool(cert), checked_only=checked_only)
        r = tx.one("SELECT * FROM oap.idp_sources WHERE id = :i", i=source_id)
    return (shape(r), counts)


def shape(r):
    """A metadata source as the API shows it: the certificate by its fingerprint only."""
    return {"id": r["id"], "url": r["url"], "auto_refresh": 1 if r["auto_refresh"] else 0,
            "enabled": 1 if r["enabled"] else 0, "last_fetched_at": timefmt.out(r["last_fetched_at"]),
            "signing_cert_sha256": fingerprint(r.get("signing_cert"))}
