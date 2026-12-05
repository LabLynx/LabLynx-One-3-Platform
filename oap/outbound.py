# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Requests the platform makes to an address an administrator set.

An identity provider's metadata source, the timestamping authority and the mail server are addresses a site
administrator types. The platform may reach them, but never an address inside the server's own network: this machine
(loopback), a cloud provider's instance metadata (link-local, 169.254.169.254), private and shared ranges, or any
other address that is not on the public internet. The check is made on the address the name resolves to, at the
moment of connecting, and the connection is made to that same checked address, so a name that resolves differently a
second later gains nothing. A redirect is followed only to http or https (https only, when the first address had to
be https), and every hop is checked the same way. A login (an Authorization header) is never carried onto a redirect
(security code review of the 0.3.0 test copy, round 2, F-017). No proxy from the environment is used.

An installation that runs its own identity provider, timestamping authority or mail relay on its private network
names those networks in OAP_OUTBOUND_ALLOW (the server's environment file: an operator's setting, never one the API
can change), as a comma-separated list of single addresses or networks in CIDR form (address/prefix)."""
import http.client
import ipaddress
import os
import socket
import urllib.error
import urllib.request

ENV = "OAP_OUTBOUND_ALLOW"
MAX_REDIRECTS = 5
_configured = ()


class Refused(urllib.error.URLError):
    """The address is inside the server's own network, or a redirect left http(s)."""

    def __init__(self, why):
        super().__init__(why)
        self.why = why

    def __str__(self):
        return self.why


def configure(allow):
    """The process settings' OAP_OUTBOUND_ALLOW (the environment file), set once when the application is made."""
    global _configured
    _configured = tuple(_networks(allow))


def _networks(text):
    out = []
    for part in str(text or "").replace(";", ",").split(","):
        part = part.strip()
        if part:
            out.append(ipaddress.ip_network(part, strict=False))
    return out


def _allowed():
    return tuple(_configured) + tuple(_networks(os.environ.get(ENV, "")))


def check_address(ip):
    """None when the platform may connect to ip; otherwise why not."""
    a = ipaddress.ip_address(ip.split("%", 1)[0])
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    if any(a in n for n in _allowed()):
        return None
    if a.is_global and not (a.is_multicast or a.is_reserved):
        return None
    return "the address %s is inside the server's own network" % a


def _connect(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None, *a, **kw):
    """socket.create_connection, to a resolved and checked address only."""
    host, port = address
    try:
        infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    except socket.gaierror as ex:
        raise urllib.error.URLError(ex)
    why = None
    err = None
    for family, kind, proto, _canon, sa in infos:
        why = check_address(sa[0])
        if why:
            continue
        s = socket.socket(family, kind, proto)
        try:
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                s.settimeout(timeout)
            if source_address:
                s.bind(source_address)
            s.connect(sa)
            return s
        except OSError as ex:
            err = ex
            s.close()
    if err is not None:
        raise err
    raise Refused("Refused: %s (%s)." % (why or "no address", host))


def connect(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None):
    """A TCP connection to (host, port) for an address an administrator set that is not a web address: the mail
    server (oap/mail.py). Resolved, checked and connected exactly as urlopen's connections are."""
    return _connect(address, timeout, source_address)


class _HTTP(http.client.HTTPConnection):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._create_connection = _connect


class _HTTPS(http.client.HTTPSConnection):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._create_connection = _connect


class _HTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_HTTP, req)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_HTTPS, req, context=self._context)


class _Redirects(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS

    def __init__(self, https_only):
        self.https_only = https_only

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        scheme = newurl.split(":", 1)[0].lower()
        if scheme not in (("https",) if self.https_only else ("http", "https")):
            raise Refused("Refused: a redirect to a %s address." % scheme)
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            for k in [k for k in new.headers if k.lower() == "authorization"]:
                del new.headers[k]          # a login is for the address it was set for, never where a redirect points
        return new


def urlopen(req, timeout, https_only=False):
    """urllib.request.urlopen for an address an administrator set: see the module's description."""
    url = req.full_url if isinstance(req, urllib.request.Request) else str(req)
    scheme = url.split(":", 1)[0].lower()
    if scheme not in (("https",) if https_only else ("http", "https")):
        raise Refused("Refused: a %s address." % scheme)
    opener = urllib.request.OpenerDirector()
    for h in (urllib.request.ProxyHandler({}), urllib.request.UnknownHandler(), _HTTPHandler(), _HTTPSHandler(),
              urllib.request.HTTPDefaultErrorHandler(), _Redirects(https_only), urllib.request.HTTPErrorProcessor()):
        opener.add_handler(h)
    try:
        return opener.open(req, timeout=timeout)
    except urllib.error.HTTPError:
        raise
    except urllib.error.URLError as ex:
        if isinstance(ex.reason, Refused):          # urllib wraps what the connection raised
            raise ex.reason
        raise
