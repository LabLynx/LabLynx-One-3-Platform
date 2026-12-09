# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The SAML 2.0 service provider: single sign-on and single logout against the identity
providers recorded in oap.idps (their signing certificates in oap.idp_certs, their endpoints in
oap.idp_endpoints).

The flow (service-provider initiated only):
1. /auth/saml/login builds an AuthnRequest and sends the browser to the identity provider: a
   redirect (HTTP-Redirect binding) when the provider records one, otherwise a small page that
   posts the request (HTTP-POST binding). The request is signed with LabLynx OAP's own key. The
   request id, where to return and whether it was passive are kept in a short-lived signed
   cookie bound to this browser, so a response can only finish a sign-in this browser started.
   Every request asks for a fresh sign-in (ForceAuthn="true"); none is passive (#103 R42).
2. /auth/saml/acs receives the provider's Response and accepts it only when all of these hold:
   it answers the request this browser started (InResponseTo and the cookie), it carries exactly
   one assertion (encrypted assertions are refused), the assertion or the whole response is
   signed by a certificate recorded for the issuing provider (xmldsig.verify), the audience is
   this service provider, the bearer confirmation names this ACS URL and has not expired, the
   conditions' time window holds (three minutes' clock allowance), and the assertion has not
   been accepted before (oap.saml_replay), it carries an AuthnContextClassRef that proves a
   multi-factor sign-in (#103 R95), and its AuthnInstant is no more than 60 seconds ahead (sso.py
   also checks it is not before the request). The person is then matched by email address, without
   regard to case; no account is created here, because accounts come from the 2.x sync.
3. /auth/saml/sls ends sessions on the provider's request and finishes a sign-out LabLynx OAP began.
"""
import base64
import datetime as dt
import hashlib
import hmac
import html
import json
import os
import secrets
import time
import zlib
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from . import xmldsig

SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
MD = "urn:oasis:names:tc:SAML:2.0:metadata"
BINDING_REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
BINDING_POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
# How an endpoint's binding is stored (oap.idp_endpoints.binding), the same codes 2.x stores and its
# API names: 1 is HTTP-Redirect, 0 is HTTP-POST. Every reader and writer of the column uses these two.
CODE_REDIRECT = 1
CODE_POST = 0
BINDING_CODES = {BINDING_REDIRECT: CODE_REDIRECT, BINDING_POST: CODE_POST}
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
NO_PASSIVE = "urn:oasis:names:tc:SAML:2.0:status:NoPassive"
EMAIL_FORMAT = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
# MULTI-FACTOR SIGN-IN (#103 R95). A sign-in counts only when the provider's assertion says, in an
# AuthnContextClassRef, that more than one factor was used. The values that mean that are the setting
# saml_mfa_classes (OAP_SAML_MFA_CLASSES); left empty, this one, which a provider following NIST SP 800-63
# sends after a multi-factor sign-in. No setting turns the check off: an empty list is the default, never "any".
MFA_DEFAULT = ("urn:oasis:names:tc:SAML:2.0:post:ac:classes:nist-800-63:3",)
# FRESH SIGN-IN (#103 R42). The provider's AuthnInstant may be at most this many seconds after the server's clock (a
# provider clock that is ahead), and never before the time the request was sent. Fixed: no setting changes it.
AUTHN_AHEAD = 60

SKEW = 180                    # seconds of clock difference allowed with the identity provider
REQUEST_TTL = 600             # a sign-in must finish within ten minutes of starting
MAX_PENDING = 4               # sign-ins started at once in one browser (several tabs)
REQ_COOKIE = "oap_saml_req"
# A browser keeps a cookie only while its name and value together are at most 4096 bytes (RFC 6265 6.1's minimum, and what
# Chromium and Firefox enforce); over that it drops it silently, and the identity provider's answer then matches no request.
# Each pending sign-in carries its page (up to 2048 characters, safe_next, more once JSON escapes it), so a long page, or
# several tabs, could pass that. The cookie also rides in the answer's headers beside the identity
# provider's signed request address (about 1 KB) or the page itself, and a proxy in front of the Platform reads an answer's
# headers into one buffer, 4 KB by default in nginx (proxy_buffer_size), refusing more as 502 Bad Gateway: a sign-in walk met
# exactly that with a 1,900-character page. So fit_pending keeps the cookie within half of it. That also bounds the page
# an answer later sends the browser to (a page kept whole in the cookie is under about 1,300 characters), so the answer
# that carries both, the identity provider's at the Platform, fits as well.
PENDING_COOKIE_LIMIT = 2048
# A page also travels in addresses: the site's redirect to the Platform's sign-in carries it form-encoded (_to_platform),
# and the hand-over's 303 and the identity provider's answer send the browser to it. An address escapes what it cannot
# carry, so '"' becomes %22 (three bytes) and an accented letter two escaped bytes (six characters): a page of 2048 such characters would be a
# 6-12 KB Location, past the front's 4 KB answer headers (502) and its 8 KB request line (414). So a
# page is bounded by its length once fully escaped (quote with nothing safe, the most any of those addresses escapes it),
# and one longer is trimmed as fit_pending trims: to its path, then to its site's root. 2560 lets every page of 2048
# characters that needs little escaping through whole, and keeps the longest Location under about 2.8 KB.
NEXT_ESCAPED_LIMIT = 2560


def req_cookie_name(cfg):
    """The name of the cookie holding a sign-in in progress at this install."""
    return "__Host-" + REQ_COOKIE if cfg.session_cookie_host_prefix else REQ_COOKIE


SLO_COOKIE = "oap_saml_slo"
MAX_SLO = 4                   # sign-outs at the provider one browser can be waiting on at once
SLO_PURPOSE = b"saml-logout-state"


def slo_cookie_name(cfg):
    """The name of the cookie holding the sign-outs this browser asked the identity provider for and has not had answered
    (3.0.1 F-015): a LogoutResponse counts only as the answer to one of them."""
    return "__Host-" + SLO_COOKIE if cfg.session_cookie_host_prefix else SLO_COOKIE


class SamlError(Exception):
    """A refusal: status is the HTTP status to answer, message says why in plain words."""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


class NotConfigured(SamlError):
    def __init__(self, why):
        super().__init__(503, "Single sign-on is not set up on this server: %s." % why)


class ProviderStatus(SamlError):
    """The identity provider answered, but not with a sign-in (for example NoPassive)."""

    def __init__(self, code, sub, rid):
        super().__init__(403, "The identity provider did not sign you in (%s)." % (sub or code).rsplit(":", 1)[-1])
        self.code, self.sub, self.rid = code, sub, rid


# ----------------------------------------------------------------------------- configuration
@dataclass
class SP:
    entity_id: str
    acs_url: str
    sls_url: str
    metadata_url: str
    key: object
    cert: object
    authn_context: tuple = ()      # AuthnContextClassRef values the request names; empty: none named
    mfa_classes: tuple = MFA_DEFAULT  # values that prove multi-factor; a sign-in without one of them is refused
    # On an installation with a setup record (#103 R95 (2), (6)): entityid -> the values listed for that provider in the
    # setup record or its newest checked entry. Set, it replaces mfa_classes: the process setting never counts there,
    # and a provider with none listed signs nobody in.
    mfa_for: object = None

    @property
    def cert_b64(self):
        return base64.b64encode(self.cert.public_bytes(serialization.Encoding.DER)).decode("ascii")


_KEY_CACHE = {}


def _read_keypair(key_path, crt_path):
    try:
        stamp = (os.stat(key_path).st_mtime_ns, os.stat(crt_path).st_mtime_ns)
    except OSError:
        raise NotConfigured("the service provider key or certificate file is missing") from None
    hit = _KEY_CACHE.get((key_path, crt_path))
    if hit and hit[0] == stamp:
        return hit[1], hit[2]
    try:
        with open(key_path, "rb") as fh:
            key = serialization.load_pem_private_key(fh.read(), password=None)
        with open(crt_path, "rb") as fh:
            cert = x509.load_pem_x509_certificate(fh.read())
    except (OSError, ValueError, TypeError):
        raise NotConfigured("the service provider key or certificate cannot be read") from None
    if key.public_key().public_numbers() != cert.public_key().public_numbers():
        raise NotConfigured("the service provider key and certificate do not belong together")
    _KEY_CACHE[(key_path, crt_path)] = (stamp, key, cert)
    return key, cert


def sp_from_settings(cfg):
    base = cfg.base_url + cfg.root_path + "/auth/saml"
    key, cert = _read_keypair(cfg.saml_sp_key, cfg.saml_sp_crt)
    return SP(entity_id=cfg.saml_sp_entity_id or base + "/metadata", acs_url=base + "/acs", sls_url=base + "/sls",
              metadata_url=base + "/metadata", key=key, cert=cert,
              authn_context=tuple((getattr(cfg, "saml_authn_context", "") or "").split()),
              mfa_classes=mfa_classes(cfg))


def mfa_classes(cfg):
    """The AuthnContextClassRef values that prove a multi-factor sign-in at this install: the setting, else MFA_DEFAULT."""
    return tuple((getattr(cfg, "saml_mfa_classes", "") or "").split()) or MFA_DEFAULT


@dataclass
class IdP:
    id: int
    name: str
    entityid: str
    email_attr: str
    fname_attr: str = None
    lname_attr: str = None
    sso: tuple = None          # (binding URN, location)
    slo: tuple = None
    certs: list = field(default_factory=list)


def _pick(rows, slo):
    """The provider's endpoint of one kind: HTTP-Redirect when it records one, else HTTP-POST."""
    mine = [r for r in rows if bool(r["is_slo"]) == slo]
    for want, urn in ((CODE_REDIRECT, BINDING_REDIRECT), (CODE_POST, BINDING_POST)):
        for r in mine:
            if r["binding"] == want:
                return (urn, r["location"])
    return None


def load_idp(tx, idp_id=None, entityid=None):
    """An enabled identity provider by id or entity id; with neither, the only enabled one."""
    if idp_id is not None:
        rows = tx.all("SELECT * FROM oap.idps WHERE id = :i AND enabled", i=idp_id)
    elif entityid is not None:
        rows = tx.all("SELECT * FROM oap.idps WHERE entityid = :e AND enabled", e=entityid)
    else:
        rows = tx.all("SELECT * FROM oap.idps WHERE enabled ORDER BY id")
        if len(rows) > 1:
            raise SamlError(400, "More than one identity provider is enabled: name one with idp=<id>.")
    if not rows:
        raise SamlError(400 if (idp_id is not None or entityid is not None) else 503,
                        "No such identity provider is enabled." if (idp_id is not None or entityid is not None)
                        else "Single sign-on is not set up on this server: no identity provider is enabled.")
    r = rows[0]
    eps = tx.all("SELECT is_slo, binding, location FROM oap.idp_endpoints WHERE idp_id = :i ORDER BY id", i=r["id"])
    certs = []
    for c in tx.all("SELECT x509 FROM oap.idp_certs WHERE idp_id = :i AND purpose = 0 ORDER BY id", i=r["id"]):
        try:
            certs.append(xmldsig.load_cert(c["x509"]))
        except ValueError:
            continue
    return IdP(id=r["id"], name=r["name"], entityid=r["entityid"], email_attr=r["email_attr"] or "email",
               fname_attr=r["fname_attr"], lname_attr=r["lname_attr"], sso=_pick(eps, False), slo=_pick(eps, True),
               certs=certs)


# --------------------------------------------------------------------------------- helpers
def _now():
    return dt.datetime.now(dt.timezone.utc)


def instant(t=None):
    return (t or _now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_instant(s):
    """An xs:dateTime as SAML writes it (UTC, optional fractional seconds) to an aware datetime."""
    if not s:
        return None
    s = s.strip()
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        if "." in s:
            head, rest = s.split(".", 1)
            frac = "".join(ch for ch in rest if ch.isdigit())
            tz = rest[len(frac):]
            s = head + "." + (frac + "000000")[:6] + tz
        t = dt.datetime.fromisoformat(s)
    except ValueError:
        raise SamlError(400, "The identity provider sent a time LabLynx OAP cannot read.") from None
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone.utc)
    return t


def new_id():
    return "_" + secrets.token_hex(20)


def _esc(s):
    return html.escape(s or "", quote=True)


def safe_next(value, base_url):
    """Where to send the browser afterwards: a path on this site, never somewhere else."""
    v = (value or "").strip()
    if not v:
        return "/"
    if v.startswith(base_url.rstrip("/") + "/"):
        p = urlparse(base_url)
        v = v[len("%s://%s" % (p.scheme, p.netloc)):]
    if (not v.startswith("/") or v.startswith("//") or "\\" in v or len(v) > 2048
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in v)):
        raise SamlError(400, "Incorrect value for next: it must be a path on this site.")
    return fit_next(v)


def escaped_length(page):
    """The page's length once an address escapes everything in it that is not a letter, a digit or one of _.-~."""
    return len(quote(page or "", safe=""))


def fit_next(page):
    """The page, or a shorter page on the same site, whose escaped length is within NEXT_ESCAPED_LIMIT."""
    while page is not None and escaped_length(page) > NEXT_ESCAPED_LIMIT:
        page = _shorter_page(page)
    return page or "/"


def _with_marker(path, key, value):
    """path with key=value added to its query. The marker goes before a #fragment, never inside it (D.1272: appended
    to the end, a page carrying a # took the marker into the fragment, where the server never sees it)."""
    page, hash_, fragment = (path or "").partition("#")
    return page + ("&" if "?" in page else "?") + urlencode({key: value}) + hash_ + fragment


# ------------------------------------------------------------------- the request cookie
def _state_key(pepper, purpose=b"saml-request-state"):
    """The key a cookie of signed state is sealed with. Sign-ins and sign-outs have their own, so an entry of one can
    never be read as the other (an answer to a sign-out is never taken as an answer to a sign-in)."""
    return hmac.new(pepper, purpose, hashlib.sha256).digest()


def pack_pending(pepper, pending, purpose=b"saml-request-state"):
    body = base64.urlsafe_b64encode(json.dumps(pending, separators=(",", ":")).encode()).rstrip(b"=")
    mac = base64.urlsafe_b64encode(hmac.new(_state_key(pepper, purpose), body, hashlib.sha256).digest()).rstrip(b"=")
    return (body + b"." + mac).decode("ascii")


def _shorter_page(page):
    """The page one step shorter, as handoff.make trims a code's page: without its query and fragment, then its site's
    root. None when it is a root already. Only ever a prefix of the same address, so it stays on the same site."""
    page = page or "/"
    path = page.split("#", 1)[0].split("?", 1)[0]
    if path != page:
        return path
    if page.startswith(("https://", "http://")):
        p = urlparse(page)
        root = "%s://%s/" % (p.scheme, p.netloc)
    else:
        root = "/"
    return root if root != page else None


def fit_pending(pepper, pending, name):
    """The packed pending sign-ins, at most MAX_PENDING of them, so that the cookie called name stays within
    PENDING_COOKIE_LIMIT: a browser keeps it and a proxy passes the answer. While it would not fit, the longest
    page held is trimmed a step (to its path, then to its site's root), and only when every page is a root already is the
    oldest sign-in let go. The sign-in itself never depends on the page: a trimmed one still completes, and lands on the
    shorter page."""
    items = [dict(p) for p in pending[-MAX_PENDING:]]
    while True:
        value = pack_pending(pepper, items)
        if len(name) + 1 + len(value) <= PENDING_COOKIE_LIMIT or not items:
            return value
        longer = [(len(p.get("next") or ""), i) for i, p in enumerate(items) if _shorter_page(p.get("next")) is not None]
        if longer:
            i = max(longer)[1]
            items[i]["next"] = _shorter_page(items[i].get("next"))
        else:
            items.pop(0)


def unpack_pending(pepper, value, purpose=b"saml-request-state", most=MAX_PENDING):
    """The sign-ins this browser has started and not finished (a forged or stale cookie is empty). With
    purpose=SLO_PURPOSE, the sign-outs it asked the identity provider for and has not had answered."""
    try:
        body, mac = (value or "").encode("ascii").split(b".", 1)
        want = base64.urlsafe_b64encode(hmac.new(_state_key(pepper, purpose), body, hashlib.sha256).digest()).rstrip(b"=")
        if not hmac.compare_digest(mac, want):
            return []
        items = json.loads(base64.urlsafe_b64decode(body + b"=" * (-len(body) % 4)))
    except (ValueError, UnicodeError):
        return []
    if not isinstance(items, list):
        return []
    now = time.time()
    return [p for p in items if isinstance(p, dict) and p.get("exp", 0) > now][-most:]


# ----------------------------------------------------------------------- outgoing messages
def authn_request(sp, idp, rid, passive=False):
    """Every request asks for a fresh sign-in (ForceAuthn="true") and is never passive (#103 R42): a request
    for a passive one is refused here, so no code path can send IsPassive."""
    if passive:
        raise SamlError(400, "A sign-in is never started without the person: press Sign in.")
    # With OAP_SAML_AUTHN_CONTEXT set, the request names the authentication the site requires (multi-factor, say), and
    # read_response refuses an assertion that does not say it was done that way
    ctx = ""
    if getattr(sp, "authn_context", ()):
        ctx = ('<samlp:RequestedAuthnContext Comparison="exact">%s</samlp:RequestedAuthnContext>'
               % "".join("<saml:AuthnContextClassRef>%s</saml:AuthnContextClassRef>" % _esc(c) for c in sp.authn_context))
    return ('<samlp:AuthnRequest xmlns:samlp="%s" xmlns:saml="%s" ID="%s" Version="2.0" IssueInstant="%s" '
            'Destination="%s" AssertionConsumerServiceURL="%s" ProtocolBinding="%s" ForceAuthn="true">'
            '<saml:Issuer>%s</saml:Issuer>%s</samlp:AuthnRequest>'
            % (SAMLP, SAML, rid, instant(), _esc(idp.sso[1]), _esc(sp.acs_url), BINDING_POST,
               _esc(sp.entity_id), ctx))


def logout_request(sp, idp, name_id, session_index=None, name_id_format=None):
    rid = new_id()
    fmt = ' Format="%s"' % _esc(name_id_format) if name_id_format else ""
    si = "<samlp:SessionIndex>%s</samlp:SessionIndex>" % _esc(session_index) if session_index else ""
    return rid, ('<samlp:LogoutRequest xmlns:samlp="%s" xmlns:saml="%s" ID="%s" Version="2.0" IssueInstant="%s" '
                 'Destination="%s"><saml:Issuer>%s</saml:Issuer><saml:NameID%s>%s</saml:NameID>%s'
                 '</samlp:LogoutRequest>'
                 % (SAMLP, SAML, rid, instant(), _esc(idp.slo[1]), _esc(sp.entity_id), fmt, _esc(name_id), si))


def logout_response(sp, idp, in_response_to, status=SUCCESS):
    return ('<samlp:LogoutResponse xmlns:samlp="%s" xmlns:saml="%s" ID="%s" Version="2.0" IssueInstant="%s" '
            'Destination="%s" InResponseTo="%s"><saml:Issuer>%s</saml:Issuer><samlp:Status>'
            '<samlp:StatusCode Value="%s"/></samlp:Status></samlp:LogoutResponse>'
            % (SAMLP, SAML, new_id(), instant(), _esc(idp.slo[1]), _esc(in_response_to), _esc(sp.entity_id),
               status))


def _deflate(xml_text):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return base64.b64encode(c.compress(xml_text.encode("utf-8")) + c.flush()).decode("ascii")


def inflate(b64):
    try:
        raw = base64.b64decode(b64, validate=False)
        d = zlib.decompressobj(-15)
        out = d.decompress(raw, xmldsig.MAX_BYTES + 1)
    except (ValueError, zlib.error):
        raise SamlError(400, "The SAML message is not encoded as the redirect binding requires.") from None
    if len(out) > xmldsig.MAX_BYTES:
        raise SamlError(400, "The SAML message is too large.")
    return out


def redirect_url(sp, location, param, xml_text, relay_state=None):
    """HTTP-Redirect binding: deflated, base64, and signed over the query string with LabLynx OAP's key."""
    parts = [(param, _deflate(xml_text))]
    if relay_state:
        parts.append(("RelayState", relay_state))
    parts.append(("SigAlg", xmldsig.RSA_SHA256))
    query = "&".join("%s=%s" % (k, quote(v, safe="")) for k, v in parts)
    sig = sp.key.sign(query.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    query += "&Signature=" + quote(base64.b64encode(sig).decode("ascii"), safe="")
    return location + ("&" if "?" in location else "?") + query


def post_page(sp, location, param, xml_text, relay_state, sign_id=None):
    """HTTP-POST binding: a page that posts the message to the provider at once (a button if
    scripts are off). The message is signed inside the XML."""
    if sign_id:
        xml_text = xmldsig.sign(xml_text, sign_id, sp.key, sp.cert)
    value = base64.b64encode(xml_text.encode("utf-8")).decode("ascii")
    rs = '<input type="hidden" name="RelayState" value="%s">' % _esc(relay_state) if relay_state else ""
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Signing in</title></head>'
            '<body><form id="f" method="post" action="%s"><input type="hidden" name="%s" value="%s">%s'
            '<noscript><button type="submit">Continue</button></noscript></form>'
            '<script src="%s"></script></body></html>'
            % (_esc(location), param, value, rs, SUBMIT_SCRIPT))


# #103 R101: no page carries an inline script. The one script a posting page runs is this file, served by the platform
# itself (X-120), and the page's policy allows scripts from the site alone.
SUBMIT_PATH = "/submit.js"
SUBMIT_SCRIPT = "/auth/saml/submit.js"
SUBMIT_JS = 'document.getElementById("f").submit();\n'


def post_csp(location):
    from .. import pagepolicy
    return pagepolicy.page_policy(location)


def metadata_xml(sp):
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<md:EntityDescriptor xmlns:md="%s" xmlns:ds="%s" entityID="%s">'
            '<md:SPSSODescriptor AuthnRequestsSigned="true" WantAssertionsSigned="true" '
            'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
            '<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s'
            '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
            '<md:SingleLogoutService Binding="%s" Location="%s"/>'
            '<md:NameIDFormat>%s</md:NameIDFormat>'
            '<md:AssertionConsumerService Binding="%s" Location="%s" index="0" isDefault="true"/>'
            '</md:SPSSODescriptor></md:EntityDescriptor>\n'
            % (MD, xmldsig.DSIG, _esc(sp.entity_id), sp.cert_b64, BINDING_REDIRECT, _esc(sp.sls_url), EMAIL_FORMAT,
               BINDING_POST, _esc(sp.acs_url)))


# ----------------------------------------------------------------------- incoming messages
@dataclass
class Login:
    idp_id: int
    entity_id: str
    assertion_id: str
    name_id: str
    name_id_format: str
    session_index: str
    email: str
    attributes: dict
    expires: dt.datetime
    in_response_to: str
    authn_instant: dt.datetime = None


def _status(root):
    st = root.find(SAMLP, "Status")
    sc = st.find(SAMLP, "StatusCode") if st is not None else None
    if sc is None:
        raise SamlError(400, "The SAML message has no status.")
    sub = sc.find(SAMLP, "StatusCode")
    return sc.get("Value"), (sub.get("Value") if sub is not None else None)


def _unique_ids(root):
    seen = set()
    for e in root.iter():
        v = e.get("ID")
        if v is not None:
            if v in seen:
                raise SamlError(400, "The SAML message repeats an ID.")
            seen.add(v)


def read_response(sp, saml_response_b64, load_provider, pending_ids, now=None):
    """Validate an HTTP-POST Response. load_provider(entityid) -> IdP. Returns a Login, or raises."""
    now = now or _now()
    skew = dt.timedelta(seconds=SKEW)
    try:
        raw = base64.b64decode("".join((saml_response_b64 or "").split()), validate=True)
    except ValueError:
        raise SamlError(400, "SAMLResponse is not base64.") from None
    if not raw:
        raise SamlError(400, "SAMLResponse is missing.")
    try:
        root = xmldsig.parse(raw)
    except xmldsig.XMLError as e:
        raise SamlError(400, "The SAML response cannot be read: %s." % e) from None
    try:
        if not root.is_(SAMLP, "Response") or root.get("Version") != "2.0":
            raise SamlError(400, "This is not a SAML 2.0 Response.")
        _unique_ids(root)
        irt = root.get("InResponseTo")
        if not irt or irt not in pending_ids:
            raise SamlError(403, "This response does not answer a sign-in started in this browser.")
        dest = root.get("Destination")
        if dest is not None and dest != sp.acs_url:
            raise SamlError(403, "This response was sent to another address.")
        code, sub = _status(root)
        if code != SUCCESS:
            raise ProviderStatus(code, sub, irt)
        if root.find(SAML, "EncryptedAssertion") is not None:
            raise SamlError(400, "Encrypted assertions are not accepted: ask the identity provider to sign them instead.")
        assertions = root.find_all(SAML, "Assertion")
        if len(assertions) != 1:
            raise SamlError(400, "The response must carry exactly one assertion.")
        a = assertions[0]
        if a.get("Version") != "2.0" or not a.get("ID"):
            raise SamlError(400, "The assertion is not SAML 2.0.")
        issuer = a.find(SAML, "Issuer")
        if issuer is None or not issuer.text().strip():
            raise SamlError(400, "The assertion names no issuer.")
        idp = load_provider(issuer.text().strip())
        r_issuer = root.find(SAML, "Issuer")
        if r_issuer is not None and r_issuer.text().strip() != idp.entityid:
            raise SamlError(403, "The response and its assertion name different issuers.")
        # Signatures: every one present must verify, and one must cover the assertion.
        signed = False
        for elem in (root, a):
            if xmldsig.signature_of(elem) is not None:
                try:
                    xmldsig.verify(elem, idp.certs)
                except xmldsig.SignatureError as e:
                    raise SamlError(403, "The signature is not valid: %s." % e) from None
                signed = True
        if not signed:
            raise SamlError(403, "The assertion is not signed.")
        # From here on, everything is read from the verified assertion element only.
        ii = parse_instant(a.get("IssueInstant"))
        if ii is not None and ii > now + skew:
            raise SamlError(403, "The assertion was issued in the future.")
        cond = a.find(SAML, "Conditions")
        expires = None
        if cond is not None:
            nb = parse_instant(cond.get("NotBefore"))
            na = parse_instant(cond.get("NotOnOrAfter"))
            if nb is not None and now + skew < nb:
                raise SamlError(403, "The assertion is not valid yet.")
            if na is not None:
                if now - skew >= na:
                    raise SamlError(403, "The assertion has expired.")
                expires = na
            restrictions = cond.find_all(SAML, "AudienceRestriction")
            for ar in restrictions:
                if sp.entity_id not in [x.text().strip() for x in ar.find_all(SAML, "Audience")]:
                    raise SamlError(403, "The assertion is meant for another service (audience).")
        else:
            restrictions = []
        if not restrictions:
            raise SamlError(403, "The assertion does not name its audience.")
        subj = a.find(SAML, "Subject")
        nid = subj.find(SAML, "NameID") if subj is not None else None
        if nid is None or not nid.text().strip():
            raise SamlError(400, "The assertion carries no NameID.")
        ok_conf = None
        for sc_ in subj.find_all(SAML, "SubjectConfirmation"):
            if sc_.get("Method") != BEARER:
                continue
            d = sc_.find(SAML, "SubjectConfirmationData")
            if d is None:
                continue
            na = parse_instant(d.get("NotOnOrAfter"))
            nb = parse_instant(d.get("NotBefore"))
            if na is None or now - skew >= na or (nb is not None and now + skew < nb):
                continue
            if d.get("Recipient") != sp.acs_url:
                continue
            if d.get("InResponseTo") not in (None, irt):
                continue
            ok_conf = na
            break
        if ok_conf is None:
            raise SamlError(403, "The assertion's bearer confirmation is missing, expired, or for another address.")
        expires = min(expires, ok_conf) if expires else ok_conf
        session_index = None
        done_as = set()
        authn_at = []
        for st in a.find_all(SAML, "AuthnStatement"):
            authn_at.append(parse_instant(st.get("AuthnInstant")))
            sno = parse_instant(st.get("SessionNotOnOrAfter"))
            if sno is not None and now - skew >= sno:
                raise SamlError(403, "The identity provider's session has ended.")
            session_index = session_index or st.get("SessionIndex")
            for ac in st.find_all(SAML, "AuthnContext"):
                for ref in ac.find_all(SAML, "AuthnContextClassRef"):
                    done_as.add(ref.text().strip())
        required = tuple(getattr(sp, "authn_context", ()) or ())
        if required and not done_as & set(required):
            raise SamlError(403, "The identity provider did not sign you in the way this site requires (%s). Sign in "
                                 "again with it." % ", ".join(required))
        mfa_for = getattr(sp, "mfa_for", None)
        if mfa_for is not None:
            listed = set(mfa_for(idp.entityid) or ())
            if not listed:
                raise SamlError(403, "This identity provider's multi-factor values aren't listed for this installation "
                                     "(#103 R95), so nobody can sign in through it. Ask your site administrator.")
            if not done_as & listed:
                raise SamlError(403, "This site needs a multi-factor sign-in, and the identity provider did not say it "
                                     "used one. Sign in again with your second factor.")
        elif not done_as & set(getattr(sp, "mfa_classes", None) or MFA_DEFAULT):
            raise SamlError(403, "This site needs a multi-factor sign-in, and the identity provider did not say it "
                                 "used one. Sign in again with your second factor.")
        if not authn_at or any(t is None for t in authn_at):
            raise SamlError(403, "The identity provider did not say when you signed in: sign in again.")
        authn_instant = max(authn_at)
        if authn_instant > now + dt.timedelta(seconds=AUTHN_AHEAD):
            raise SamlError(403, "The identity provider's sign-in time is ahead of this server's clock: sign in again.")
        attrs = {}
        for ast in a.find_all(SAML, "AttributeStatement"):
            for at in ast.find_all(SAML, "Attribute"):
                vals = [v.text().strip() for v in at.find_all(SAML, "AttributeValue")]
                for k in filter(None, (at.get("Name"), at.get("FriendlyName"))):
                    attrs.setdefault(k, []).extend(vals)
        email = next((v for v in attrs.get(idp.email_attr, []) if "@" in v), None)
        if email is None and "@" in nid.text():
            email = nid.text().strip()
        if not email:
            raise SamlError(403, "The identity provider sent no email address (attribute %s)." % idp.email_attr)
        return Login(idp_id=idp.id, entity_id=idp.entityid, assertion_id=a.get("ID"), name_id=nid.text().strip(),
                     name_id_format=nid.get("Format"), session_index=session_index, email=email.strip(),
                     attributes=attrs, expires=expires, in_response_to=irt, authn_instant=authn_instant)
    except xmldsig.XMLError as e:
        raise SamlError(400, "The SAML response cannot be read: %s." % e) from None


def fresh_enough(login, sent_at):
    """True when the sign-in the provider reports happened no earlier than the request (sent_at, whole seconds since
    the epoch, rounded down because SAML instants are usually to the second). An earlier one is the provider's old
    session, which never counts (#103 R42, R95 (3))."""
    if login.authn_instant is None or sent_at is None:
        return False
    return login.authn_instant.timestamp() >= int(sent_at)


def replay_key(entity_id, assertion_id):
    return hashlib.sha256(("%s\n%s" % (entity_id, assertion_id)).encode("utf-8")).digest()


def remember_assertion(tx, login):
    """True the first time an assertion is presented; False on any later presentation."""
    tx.run("DELETE FROM oap.saml_replay WHERE expires_at < now()")
    got = tx.val("INSERT INTO oap.saml_replay (id_hash, expires_at) VALUES (:h, :e) ON CONFLICT DO NOTHING "
                 "RETURNING 1", h=replay_key(login.entity_id, login.assertion_id),
                 e=max(login.expires, _now()) + dt.timedelta(seconds=SKEW))
    return got == 1


def raw_query_parts(query_string):
    """The query's parameters exactly as the browser sent them (still percent-encoded), because a
    redirect-binding signature covers the encoded form."""
    out = {}
    for part in (query_string or "").split("&"):
        k, _, v = part.partition("=")
        if k and k not in out:
            out[k] = v
    return out


def verify_redirect(idp, query_string, param):
    """True when the redirect binding signature on a message verifies with the provider's
    certificate, False when the message is unsigned. A bad signature raises."""
    raw = raw_query_parts(query_string)
    if "Signature" not in raw:
        return False
    signed = "%s=%s" % (param, raw.get(param, ""))
    if "RelayState" in raw:
        signed += "&RelayState=" + raw["RelayState"]
    signed += "&SigAlg=" + raw.get("SigAlg", "")
    alg = unquote(raw.get("SigAlg", "").replace("+", " "))
    try:
        sig = base64.b64decode(unquote(raw["Signature"].replace("+", " ")), validate=False)
        ok = xmldsig.verify_raw(idp.certs, alg, sig, signed.encode("ascii"))
    except (xmldsig.SignatureError, ValueError, UnicodeError):
        ok = False
    if not ok:
        raise SamlError(400, "The signature on this message is not valid.")
    return True


def read_redirect_message(b64, want_local):
    try:
        root = xmldsig.parse(inflate(b64))
    except xmldsig.XMLError as e:
        raise SamlError(400, "The SAML message cannot be read: %s." % e) from None
    if not root.is_(SAMLP, want_local):
        raise SamlError(400, "Expected a SAML %s." % want_local)
    issuer = root.find(SAML, "Issuer")
    return root, (issuer.text().strip() if issuer is not None else "")


SAML_QUERY = ("SAMLRequest", "SAMLResponse", "RelayState", "SigAlg", "Signature")
LOGOUT_MAX_AGE = 300                # seconds a LogoutRequest is honored after its IssueInstant (plus SKEW)


def query_dict(query_string):
    """The query as a dict. A SAML parameter that appears twice is refused: the signature is checked over one copy, so
    acting on another would act on what nobody signed (security code review of the 0.3.0 test copy, F-009)."""
    pairs = parse_qsl(query_string or "", keep_blank_values=True)
    names = [k for k, _v in pairs]
    for k in SAML_QUERY:
        if names.count(k) > 1:
            raise SamlError(400, "The message carries %s more than once." % k)
    return dict(pairs)


def check_logout_request(tx, sp, provider, root, now=None):
    """A LogoutRequest is honored once, at this address, and only while it is fresh: Destination (when present) is this
    service's single logout address, IssueInstant is no older than LOGOUT_MAX_AGE and not in the future (both with
    SKEW), and its ID has not ended a session before (oap.saml_replay, as an assertion's is; spend_logout_request) (F-009)."""
    now = now or _now()
    skew = dt.timedelta(seconds=SKEW)
    dest = root.get("Destination")
    if dest is not None and dest != sp.sls_url:
        raise SamlError(403, "This logout request was sent to another address.")
    ii = parse_instant(root.get("IssueInstant"))
    if ii is None or ii > now + skew or ii < now - dt.timedelta(seconds=LOGOUT_MAX_AGE) - skew:
        raise SamlError(403, "This logout request is not current.")
    rid = root.get("ID") or ""
    if not rid:
        raise SamlError(400, "This logout request has no ID.")
    tx.run("DELETE FROM oap.saml_replay WHERE expires_at < now()")
    if tx.val("SELECT 1 FROM oap.saml_replay WHERE id_hash = :h", h=replay_key(provider.entityid, "logout:" + rid)):
        raise SamlError(403, "This logout request was presented before.")


def check_logout_response(tx, sp, provider, root, waiting, now=None):
    """3.0.1 F-015 / 3.0.2 F-011: a LogoutResponse is honored only as the answer to a sign-out this browser asked this
    provider for (waiting: the entries of its signed sign-out cookie), at this address, while fresh (IssueInstant within
    LOGOUT_MAX_AGE, with SKEW, and not ahead), and once: a request answered once is never answered again, even with a
    copy of the cookie kept from before (oap.saml_replay). Returns the matched entry; anything else raises."""
    now = now or _now()
    skew = dt.timedelta(seconds=SKEW)
    irt = root.get("InResponseTo") or ""
    entry = next((w for w in waiting if irt and w.get("rid") == irt), None)
    if entry is None:
        raise SamlError(403, "This sign-out answer is not for a sign-out started in this browser.")
    if str(entry.get("idp")) != str(provider.id):
        raise SamlError(403, "This sign-out answer came from a different identity provider than the one asked.")
    dest = root.get("Destination")
    if dest is not None and dest != sp.sls_url:
        raise SamlError(403, "This sign-out answer was sent to another address.")
    ii = parse_instant(root.get("IssueInstant"))
    if ii is None or ii > now + skew or ii < now - dt.timedelta(seconds=LOGOUT_MAX_AGE) - skew:
        raise SamlError(403, "This sign-out answer is not current.")
    tx.run("DELETE FROM oap.saml_replay WHERE expires_at < now()")
    got = tx.val("INSERT INTO oap.saml_replay (id_hash, expires_at) VALUES (:h, :e) ON CONFLICT DO NOTHING RETURNING 1",
                 h=replay_key(provider.entityid, "logout-answered:" + irt),
                 e=now + dt.timedelta(seconds=REQUEST_TTL + LOGOUT_MAX_AGE + 2 * SKEW))
    if got != 1:
        raise SamlError(403, "This sign-out was answered before.")
    return entry


def spend_logout_request(tx, provider, root):
    """A LogoutRequest that ended a session is never honored again (F-009). One that ended nothing is not spent, so the
    same message reaching the person's own browser after another one still signs them out."""
    ii = parse_instant(root.get("IssueInstant")) or _now()
    tx.run("INSERT INTO oap.saml_replay (id_hash, expires_at) VALUES (:h, :e) ON CONFLICT DO NOTHING",
           h=replay_key(provider.entityid, "logout:" + (root.get("ID") or "")),
           e=ii + dt.timedelta(seconds=LOGOUT_MAX_AGE + 2 * SKEW))
