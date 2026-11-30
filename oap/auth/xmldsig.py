# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Just enough XML for SAML: a safe parser, Exclusive XML Canonicalization 1.0, and enveloped
XML signatures (verify and sign), built on the standard library's expat and on cryptography.

Why not a library. The usual Python SAML stacks need lxml or xmlsec. lxml's prebuilt wheels link
GNU libiconv (LGPL) statically, signxml pulls in certifi (MPL-2.0), and xmlsec needs system
libraries; LabLynx OAP keeps its runtime dependencies permissive and few. SAML needs a small,
fixed subset of XML signatures, so LabLynx OAP implements exactly that subset and refuses the rest:

* Parsing refuses any document type declaration (so no entity expansion and no external fetch),
  processing instructions inside the document element, anything over MAX_BYTES, and elements nested
  past MAX_DEPTH, while reading, so a deep document costs nothing and walking the tree is safe.
* Canonicalization is Exclusive C14N 1.0 without comments, with the InclusiveNamespaces prefix
  list, which is what SAML identity providers sign with. Its output is checked in the tests
  against an independent implementation (libxml2) on known vectors.
* A signature is accepted only when it is a direct child of the element it signs, has exactly
  one Reference whose URI is '#' plus that element's ID, uses only the enveloped-signature and
  exclusive canonicalization transforms, and SHA-256 or stronger. SHA-1 is refused. The key is
  never taken from the document's KeyInfo: only certificates the site already trusts are used.
  The caller then reads data only from the element that was verified, which is what defeats
  signature-wrapping attacks.
"""
import base64
import hashlib
import hmac
import xml.parsers.expat

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

MAX_BYTES = 256 * 1024
MAX_DEPTH = 64                  # far deeper than any SAML message, which is a dozen or so
XML_NS = "http://www.w3.org/XML/1998/namespace"
DSIG = "http://www.w3.org/2000/09/xmldsig#"
EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"

SIG_ALGS = {
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256": ("rsa", hashes.SHA256),
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384": ("rsa", hashes.SHA384),
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512": ("rsa", hashes.SHA512),
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": ("ec", hashes.SHA256),
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384": ("ec", hashes.SHA384),
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": ("ec", hashes.SHA512),
}
DIGEST_ALGS = {
    "http://www.w3.org/2001/04/xmlenc#sha256": hashlib.sha256,
    "http://www.w3.org/2001/04/xmldsig-more#sha384": hashlib.sha384,
    "http://www.w3.org/2001/04/xmlenc#sha512": hashlib.sha512,
}
RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"


class XMLError(ValueError):
    """The document is not one LabLynx OAP will read."""


class SignatureError(ValueError):
    """The signature is missing, malformed, or does not verify."""


# --------------------------------------------------------------------------------- the tree
class Element:
    __slots__ = ("qname", "prefix", "local", "attrs", "nsdecls", "children", "parent")

    def __init__(self, qname, attrs, parent):
        self.qname = qname
        self.prefix, _, self.local = qname.rpartition(":")
        self.attrs = {}                 # qualified name -> value, namespace declarations excluded
        self.nsdecls = {}               # prefix ('' for the default) -> namespace URI
        for k, v in attrs.items():
            if k == "xmlns":
                self.nsdecls[""] = v
            elif k.startswith("xmlns:"):
                self.nsdecls[k[6:]] = v
            else:
                self.attrs[k] = v
        self.children = []              # Element or str
        self.parent = parent

    # -- namespaces -------------------------------------------------------------------------
    def resolve(self, prefix):
        """The namespace URI bound to prefix here ('' when the default namespace is unset)."""
        if prefix == "xml":
            return XML_NS
        e = self
        while e is not None:
            if prefix in e.nsdecls:
                return e.nsdecls[prefix]
            e = e.parent
        if prefix == "":
            return ""
        raise XMLError("unbound namespace prefix %r" % prefix)

    def in_scope(self):
        out = {}
        chain = []
        e = self
        while e is not None:
            chain.append(e)
            e = e.parent
        for e in reversed(chain):
            out.update(e.nsdecls)
        return out

    @property
    def ns(self):
        return self.resolve(self.prefix)

    def is_(self, ns, local):
        return self.local == local and self.ns == ns

    # -- reading ----------------------------------------------------------------------------
    def elements(self):
        return [c for c in self.children if isinstance(c, Element)]

    def find_all(self, ns, local):
        return [c for c in self.elements() if c.is_(ns, local)]

    def find(self, ns, local):
        """The single child named so, None when there is none; more than one is refused."""
        found = self.find_all(ns, local)
        if len(found) > 1:
            raise XMLError("more than one %s element" % local)
        return found[0] if found else None

    def text(self):
        return "".join(c for c in self.children if isinstance(c, str))

    def get(self, name, default=None):
        return self.attrs.get(name, default)

    def iter(self):
        yield self
        for c in self.elements():
            yield from c.iter()


def parse(data, max_bytes=MAX_BYTES):
    """The document element of an XML document, read safely (see the module notes). max_bytes is MAX_BYTES for a SAML
    message; a metadata document, read only to verify its signature, allows its own cap (people/idp_refresh.py)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    if len(data) > max_bytes:
        raise XMLError("the document is too large")
    p = xml.parsers.expat.ParserCreate()            # no namespace processing: prefixes are kept as written
    p.buffer_text = True
    root = [None]
    stack = []

    def start(name, attrs):
        parent = stack[-1] if stack else None
        if parent is None and root[0] is not None:
            raise XMLError("more than one document element")
        if len(stack) >= MAX_DEPTH:
            raise XMLError("the document is nested too deeply")
        e = Element(name, attrs, parent)
        if parent is None:
            root[0] = e
        else:
            parent.children.append(e)
        stack.append(e)

    def end(_name):
        stack.pop()

    def chars(data):
        if stack:
            kids = stack[-1].children
            if kids and isinstance(kids[-1], str):
                kids[-1] += data
            else:
                kids.append(data)

    def refuse_doctype(*_a):
        raise XMLError("a document type declaration is not allowed")

    def pi(_target, _data):
        if stack:
            raise XMLError("processing instructions are not allowed")

    p.StartElementHandler = start
    p.EndElementHandler = end
    p.CharacterDataHandler = chars
    p.StartDoctypeDeclHandler = refuse_doctype
    p.EntityDeclHandler = refuse_doctype
    p.ExternalEntityRefHandler = lambda *a: refuse_doctype()
    p.ProcessingInstructionHandler = pi
    p.CommentHandler = lambda _d: None              # comments are not part of the canonical form
    try:
        p.Parse(data, True)
    except xml.parsers.expat.ExpatError as e:
        raise XMLError("not well-formed XML (%s)" % e) from None
    if root[0] is None:
        raise XMLError("no document element")
    for e in root[0].iter():                        # every prefix in use must be bound
        e.ns
        for k in e.attrs:
            if ":" in k:
                e.resolve(k.split(":", 1)[0])
    return root[0]


# ----------------------------------------------------------------------- canonicalization
def _esc_text(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\r", "&#xD;")


def _esc_attr(s):
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;")
            .replace("\t", "&#x9;").replace("\n", "&#xA;").replace("\r", "&#xD;"))


def c14n(apex, omit=None, inclusive=()):
    """Exclusive XML Canonicalization 1.0 (no comments) of the subtree at apex, leaving out the
    element omit (the enveloped signature) and everything under it; inclusive is the
    InclusiveNamespaces prefix list. '#default' in that list changes nothing here: libxml2, which
    most identity providers sign with, renders the default namespace only where it is visibly
    used, and a signature only verifies when both sides canonicalize alike."""
    incl = {p for p in inclusive if p != "#default"}
    out = []

    def render(e, rendered):
        visible = {e.prefix}
        for k in e.attrs:
            if ":" in k:
                pfx = k.split(":", 1)[0]
                if pfx != "xml":
                    visible.add(pfx)
        scope = e.in_scope() if incl else None
        decls = {}
        for pfx in visible | incl:
            if pfx in incl and pfx not in visible:
                if pfx not in scope:
                    continue
                uri = scope[pfx]
            else:
                uri = e.resolve(pfx)
            if pfx == "" and uri == "":
                if rendered.get("", "") != "":
                    decls[""] = ""
                continue
            if rendered.get(pfx) != uri:
                decls[pfx] = uri
        if decls:
            rendered = dict(rendered)
            rendered.update(decls)
        out.append("<" + e.qname)
        for pfx in sorted(decls):
            out.append(' xmlns%s="%s"' % ((":" + pfx) if pfx else "", _esc_attr(decls[pfx])))

        def key(k):
            if ":" in k:
                pfx, local = k.split(":", 1)
                return (e.resolve(pfx), local)
            return ("", k)
        for k in sorted(e.attrs, key=key):
            out.append(' %s="%s"' % (k, _esc_attr(e.attrs[k])))
        out.append(">")
        for c in e.children:
            if isinstance(c, str):
                out.append(_esc_text(c))
            elif c is not omit:
                render(c, rendered)
        out.append("</%s>" % e.qname)

    render(apex, {})
    return "".join(out).encode("utf-8")


# ---------------------------------------------------------------------------- signatures
def load_cert(pem_or_b64):
    """An x509 certificate from PEM text or bare base64 DER (as identity-provider metadata holds it)."""
    s = (pem_or_b64 or "").strip()
    if "BEGIN CERTIFICATE" in s:
        return x509.load_pem_x509_certificate(s.encode("ascii"))
    return x509.load_der_x509_certificate(base64.b64decode("".join(s.split())))


def _verify_with(public_key, alg, sig, data):
    kind, h = SIG_ALGS[alg]
    try:
        if kind == "rsa" and isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(sig, data, padding.PKCS1v15(), h())
            return True
        if kind == "ec" and isinstance(public_key, ec.EllipticCurvePublicKey):
            # XML signatures carry ECDSA as r||s; cryptography wants DER.
            from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
            n = len(sig) // 2
            der = encode_dss_signature(int.from_bytes(sig[:n], "big"), int.from_bytes(sig[n:], "big"))
            public_key.verify(der, data, ec.ECDSA(h()))
            return True
    except InvalidSignature:
        return False
    return False


def verify_raw(certs, alg, sig, data):
    """True when any trusted certificate verifies sig over data with the named algorithm."""
    if alg not in SIG_ALGS:
        raise SignatureError("signature algorithm not accepted: %s" % alg)
    return any(_verify_with(c.public_key(), alg, sig, data) for c in certs)


def _prefix_list(transform_or_method):
    for c in transform_or_method.elements():
        if c.is_(EXC_C14N, "InclusiveNamespaces"):
            return tuple((c.get("PrefixList") or "").split())
    return ()


def signature_of(elem):
    """The ds:Signature that is a direct child of elem, or None."""
    return elem.find(DSIG, "Signature")


def verify(elem, certs, id_attr="ID"):
    """Verify the enveloped signature that is a direct child of elem against trusted certificates.
    Raises SignatureError; returns elem when it verifies."""
    if not certs:
        raise SignatureError("no trusted certificate for this identity provider")
    try:
        sig = signature_of(elem)
        if sig is None:
            raise SignatureError("not signed")
        si = sig.find(DSIG, "SignedInfo")
        sv = sig.find(DSIG, "SignatureValue")
        if si is None or sv is None:
            raise SignatureError("the signature has no SignedInfo or SignatureValue")
        cm = si.find(DSIG, "CanonicalizationMethod")
        if cm is None or cm.get("Algorithm") != EXC_C14N:
            raise SignatureError("canonicalization must be exclusive XML canonicalization without comments")
        sm = si.find(DSIG, "SignatureMethod")
        alg = sm.get("Algorithm") if sm is not None else None
        if alg not in SIG_ALGS:
            raise SignatureError("signature algorithm not accepted: %s" % alg)
        refs = si.find_all(DSIG, "Reference")
        if len(refs) != 1:
            raise SignatureError("exactly one Reference is required")
        ref = refs[0]
        want_id = elem.get(id_attr)
        if not want_id or ref.get("URI") != "#" + want_id:
            raise SignatureError("the signature does not cover this element")
        tr = ref.find(DSIG, "Transforms")
        transforms = tr.find_all(DSIG, "Transform") if tr is not None else []
        if len(transforms) != len(tr.elements() if tr is not None else []):
            raise SignatureError("unexpected content in Transforms")
        algs = [t.get("Algorithm") for t in transforms]
        if ENVELOPED not in algs or any(a not in (ENVELOPED, EXC_C14N) for a in algs) or len(algs) > 2:
            raise SignatureError("only the enveloped-signature and exclusive canonicalization transforms are accepted")
        incl = ()
        for t in transforms:
            if t.get("Algorithm") == EXC_C14N:
                incl = _prefix_list(t)
        dm = ref.find(DSIG, "DigestMethod")
        dv = ref.find(DSIG, "DigestValue")
        dalg = dm.get("Algorithm") if dm is not None else None
        if dalg not in DIGEST_ALGS or dv is None:
            raise SignatureError("digest algorithm not accepted: %s" % dalg)
        digest = DIGEST_ALGS[dalg](c14n(elem, omit=sig, inclusive=incl)).digest()
        try:
            claimed = base64.b64decode("".join(dv.text().split()), validate=True)
            value = base64.b64decode("".join(sv.text().split()), validate=True)
        except ValueError:
            raise SignatureError("the digest or signature value is not base64") from None
        if not hmac.compare_digest(digest, claimed):
            raise SignatureError("the signed content was changed (digest mismatch)")
        if not verify_raw(certs, alg, value, c14n(si, inclusive=_prefix_list(cm))):
            raise SignatureError("the signature does not verify with the identity provider's certificate")
    except XMLError as e:
        raise SignatureError(str(e)) from None
    return elem


def sign(xml_text, element_id, key, cert, alg=RSA_SHA256, digest=SHA256):
    """Return xml_text with an enveloped signature added to the element whose ID is element_id,
    placed after its Issuer child when it has one (where SAML wants it), else first. Used for
    requests LabLynx OAP sends and by the tests' local identity provider."""
    from cryptography.hazmat.primitives import serialization
    root = parse(xml_text)
    target = next((e for e in root.iter() if e.get("ID") == element_id), None)
    if target is None:
        raise XMLError("no element with that ID")
    pfx = "ds"
    sig = Element(pfx + ":Signature", {"xmlns:" + pfx: DSIG}, target)
    si = _el(sig, "ds:SignedInfo")
    _el(si, "ds:CanonicalizationMethod", Algorithm=EXC_C14N)
    _el(si, "ds:SignatureMethod", Algorithm=alg)
    ref = _el(si, "ds:Reference", URI="#" + element_id)
    trs = _el(ref, "ds:Transforms")
    _el(trs, "ds:Transform", Algorithm=ENVELOPED)
    _el(trs, "ds:Transform", Algorithm=EXC_C14N)
    _el(ref, "ds:DigestMethod", Algorithm=digest)
    dv = _el(ref, "ds:DigestValue")
    sv = _el(sig, "ds:SignatureValue")
    ki = _el(sig, "ds:KeyInfo")
    xd = _el(ki, "ds:X509Data")
    xc = _el(xd, "ds:X509Certificate")
    xc.children.append(base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii"))
    issuer = next((i for i, c in enumerate(target.children) if isinstance(c, Element) and c.local == "Issuer"), None)
    target.children.insert(0 if issuer is None else issuer + 1, sig)
    dv.children.append(base64.b64encode(DIGEST_ALGS[digest](c14n(target, omit=sig)).digest()).decode("ascii"))
    kind, h = SIG_ALGS[alg]
    data = c14n(si)
    if kind == "rsa":
        value = key.sign(data, padding.PKCS1v15(), h())
    else:
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        r, s = decode_dss_signature(key.sign(data, ec.ECDSA(h())))
        n = (key.curve.key_size + 7) // 8
        value = r.to_bytes(n, "big") + s.to_bytes(n, "big")
    sv.children.append(base64.b64encode(value).decode("ascii"))
    return serialize(root)


def _el(parent, qname, **attrs):
    e = Element(qname, attrs, parent)
    parent.children.append(e)
    return e


def serialize(root):
    """The tree as XML text (namespace declarations and attributes as held; not canonical)."""
    out = []

    def w(e):
        out.append("<" + e.qname)
        for p, u in e.nsdecls.items():
            out.append(' xmlns%s="%s"' % ((":" + p) if p else "", _esc_attr(u)))
        for k, v in e.attrs.items():
            out.append(' %s="%s"' % (k, _esc_attr(v)))
        out.append(">")
        for c in e.children:
            out.append(_esc_text(c) if isinstance(c, str) else "")
            if isinstance(c, Element):
                w(c)
        out.append("</%s>" % e.qname)
    w(root)
    return "".join(out)
