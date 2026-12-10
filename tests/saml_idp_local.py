# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""A local SAML 2.0 identity provider for LabLynx OAP's tests. Never a real one, and it sends nothing
over the network: it only builds the messages a real provider would post back through the browser.

    idp = LocalIdP()                       # its own throwaway RSA key and self-signed certificate
    idp.install(tx, binding=CODE_REDIRECT)             # rows in oap.idps, oap.idp_endpoints, oap.idp_certs
    b64 = idp.response(sp_entity=..., acs_url=..., in_response_to=rid, email="alice@example.com")

Every knob a refusal test needs is a keyword: who signs (sign="assertion" | "response" | "none"),
with which key (key=another LocalIdP's key forges it), the audience, the recipient, the times,
the status, a second assertion for wrapping tests. Test tooling only: never shipped.
"""
from oap.auth.saml import CODE_POST, CODE_REDIRECT
import base64
import datetime as dt
import secrets
import zlib
from urllib.parse import quote, urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from oap.auth import saml, xmldsig


def make_keypair(cn="LabLynx OAP test identity provider"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "LabLynx OAP test only")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30)).sign(key, hashes.SHA256()))
    return key, cert


def write_keypair(folder, key, cert):
    kp, cp = str(folder / "sp.key"), str(folder / "sp.crt")
    with open(kp, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    with open(cp, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    return kp, cp


def _t(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


# What LabLynx OpenSocial reports for a sign-in in a session where the one-time code was entered (task 1177 #651).
NIST_MFA = "urn:oasis:names:tc:SAML:2.0:post:ac:classes:nist-800-63:3"


class LocalIdP:
    def __init__(self, entityid="https://idp.test.invalid/saml2/idp/metadata.php"):
        self.entityid = entityid
        host = urlparse(entityid).netloc
        self.sso_url = "https://%s/saml2/idp/SSOService.php" % host
        self.slo_url = "https://%s/saml2/idp/SingleLogoutService.php" % host
        self.key, self.cert = make_keypair()
        self.id = None

    @property
    def cert_pem(self):
        return self.cert.public_bytes(serialization.Encoding.PEM).decode("ascii")

    def install(self, tx, binding=CODE_REDIRECT, name="Test identity provider"):
        import hashlib
        self.id = tx.val("INSERT INTO oap.idps (name, entityid, email_attr, fname_attr, lname_attr) "
                         "VALUES (:n, :e, 'email', 'firstname', 'lastname') RETURNING id", n=name, e=self.entityid)
        for slo, url in ((False, self.sso_url), (True, self.slo_url)):
            tx.run("INSERT INTO oap.idp_endpoints (idp_id, is_slo, binding, location) VALUES (:i, :s, :b, :l)",
                   i=self.id, s=slo, b=binding, l=url)
        der = self.cert.public_bytes(serialization.Encoding.DER)
        tx.run("INSERT INTO oap.idp_certs (idp_id, purpose, x509, sha256) VALUES (:i, 0, :x, :h)",
               i=self.id, x=self.cert_pem, h=hashlib.sha256(der).hexdigest())
        return self.id

    # -- the response a provider posts back to the ACS ---------------------------------------
    def assertion_xml(self, *, sp_entity, acs_url, in_response_to, email, name_id=None, assertion_id=None,
                      now=None, lifetime=300, audience=None, recipient=None, issuer=None, session_index=None,
                      not_before=None, attributes=None, authn_class=NIST_MFA, authn_instant=None,
                      session_not_on_or_after=None):
        # authn_class: the AuthnContextClassRef sent (by default OpenSocial's multi-factor value; the platform accepts any,
        # D.4711); authn_instant: the sign-in time sent, by default the assertion's own time, or False for none;
        # session_not_on_or_after: the provider's session end, sent only when given
        now = now or dt.datetime.now(dt.timezone.utc)
        extra = "".join('<saml:Attribute Name="%s"><saml:AttributeValue xsi:type="xs:string">%s</saml:AttributeValue>'
                        '</saml:Attribute>' % (k, v) for k, v in (attributes or {}).items())
        aid = assertion_id or ("_a" + secrets.token_hex(16))
        until = now + dt.timedelta(seconds=lifetime)
        nb = not_before or (now - dt.timedelta(seconds=30))
        irt = ' InResponseTo="%s"' % in_response_to if in_response_to else ""
        return aid, (
            '<saml:Assertion xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
            'xmlns:xs="http://www.w3.org/2001/XMLSchema" ID="%(aid)s" Version="2.0" IssueInstant="%(now)s">'
            '<saml:Issuer>%(iss)s</saml:Issuer>'
            '<saml:Subject><saml:NameID SPNameQualifier="%(sp)s" '
            'Format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient">%(nid)s</saml:NameID>'
            '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
            '<saml:SubjectConfirmationData NotOnOrAfter="%(until)s" Recipient="%(rcpt)s"%(irt)s/>'
            '</saml:SubjectConfirmation></saml:Subject>'
            '<saml:Conditions NotBefore="%(nb)s" NotOnOrAfter="%(until)s"><saml:AudienceRestriction>'
            '<saml:Audience>%(aud)s</saml:Audience></saml:AudienceRestriction></saml:Conditions>'
            '<saml:AuthnStatement%(ai)s%(si)s%(sno)s>'
            '<saml:AuthnContext><saml:AuthnContextClassRef>%(ac)s'
            '</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>'
            '<saml:AttributeStatement>'
            '<saml:Attribute Name="email" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">'
            '<saml:AttributeValue xsi:type="xs:string">%(email)s</saml:AttributeValue></saml:Attribute>'
            '<saml:Attribute Name="firstname"><saml:AttributeValue xsi:type="xs:string">Test</saml:AttributeValue>'
            '</saml:Attribute>%(extra)s</saml:AttributeStatement></saml:Assertion>'
        ) % {"ac": authn_class,
             "ai": "" if authn_instant is False else ' AuthnInstant="%s"' % _t(authn_instant or now), "extra": extra, "aid": aid, "now": _t(now), "iss": issuer or self.entityid, "sp": sp_entity,
             "nid": name_id or ("_n" + secrets.token_hex(8)), "until": _t(until), "rcpt": recipient or acs_url,
             "irt": irt, "nb": _t(nb), "aud": audience or sp_entity, "si": "" if session_index is False else ' SessionIndex="%s"' % (session_index or ("_s" + secrets.token_hex(8))),
             "email": email,
             "sno": ' SessionNotOnOrAfter="%s"' % _t(session_not_on_or_after) if session_not_on_or_after else ""}

    def response(self, *, sp_entity, acs_url, in_response_to, email="alice@example.com", sign="assertion", key=None,
                 status=saml.SUCCESS, sub_status=None, destination=None, extra_assertion=None, raw=False, **kw):
        now = kw.get("now") or dt.datetime.now(dt.timezone.utc)
        aid, a = self.assertion_xml(sp_entity=sp_entity, acs_url=acs_url, in_response_to=in_response_to,
                                    email=email, **kw)
        key = key or self.key
        if sign == "assertion":
            # sign the assertion on its own, then embed it
            doc = xmldsig.sign('<saml:Assertion xmlns:saml="%s"' % saml.SAML + a[len("<saml:Assertion"):],
                               aid, key, self.cert)
            a = doc.replace(' xmlns:saml="%s"' % saml.SAML, "", 1)
        sub = '<samlp:StatusCode Value="%s"/>' % sub_status if sub_status else ""
        body = a if status == saml.SUCCESS else ""
        rid = "_r" + secrets.token_hex(16)
        xml_text = ('<samlp:Response xmlns:samlp="%s" xmlns:saml="%s" ID="%s" Version="2.0" IssueInstant="%s" '
                    'Destination="%s" InResponseTo="%s"><saml:Issuer>%s</saml:Issuer>'
                    '<samlp:Status><samlp:StatusCode Value="%s">%s</samlp:StatusCode></samlp:Status>%s%s'
                    '</samlp:Response>'
                    % (saml.SAMLP, saml.SAML, rid, _t(now), destination or acs_url, in_response_to, self.entityid,
                       status, sub, body, extra_assertion or ""))
        if sign == "response":
            xml_text = xmldsig.sign(xml_text, rid, key, self.cert)
        if raw:
            return xml_text
        return base64.b64encode(xml_text.encode("utf-8")).decode("ascii")

    # -- single logout ----------------------------------------------------------------------
    def redirect_query(self, param, xml_text, relay_state=None, sign=True, key=None):
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        parts = [(param, base64.b64encode(c.compress(xml_text.encode()) + c.flush()).decode())]
        if relay_state:
            parts.append(("RelayState", relay_state))
        if sign:
            parts.append(("SigAlg", xmldsig.RSA_SHA256))
        q = "&".join("%s=%s" % (k, quote(v, safe="")) for k, v in parts)
        if sign:
            sig = (key or self.key).sign(q.encode(), padding.PKCS1v15(), hashes.SHA256())
            q += "&Signature=" + quote(base64.b64encode(sig).decode(), safe="")
        return q

    def logout_request(self, sp_entity, sls_url, name_id, session_index=None):
        si = "<samlp:SessionIndex>%s</samlp:SessionIndex>" % session_index if session_index else ""
        return ('<samlp:LogoutRequest xmlns:samlp="%s" xmlns:saml="%s" ID="_l%s" Version="2.0" IssueInstant="%s" '
                'Destination="%s"><saml:Issuer>%s</saml:Issuer><saml:NameID SPNameQualifier="%s">%s</saml:NameID>%s'
                '</samlp:LogoutRequest>' % (saml.SAMLP, saml.SAML, secrets.token_hex(8),
                                            _t(dt.datetime.now(dt.timezone.utc)), sls_url, self.entityid,
                                            sp_entity, name_id, si))

    def logout_response(self, sls_url, in_response_to, issue_instant=None):
        return ('<samlp:LogoutResponse xmlns:samlp="%s" xmlns:saml="%s" ID="_lr%s" Version="2.0" IssueInstant="%s" '
                'Destination="%s" InResponseTo="%s"><saml:Issuer>%s</saml:Issuer><samlp:Status>'
                '<samlp:StatusCode Value="%s"/></samlp:Status></samlp:LogoutResponse>'
                % (saml.SAMLP, saml.SAML, secrets.token_hex(8), _t(issue_instant or dt.datetime.now(dt.timezone.utc)),
                   sls_url, in_response_to, self.entityid, saml.SUCCESS))
