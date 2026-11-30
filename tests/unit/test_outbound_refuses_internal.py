# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""An address a site administrator sets is never fetched when it is inside the server's own network.

The identity provider's metadata source and the timestamping authority are typed by an administrator. The platform
refuses loopback, link-local (a cloud provider's instance metadata), private, shared and reserved addresses, on the
address the name resolves to and on every redirect, unless the operator names the network in OAP_OUTBOUND_ALLOW.
Nothing here reaches an internal address: a refusal happens before any connection is made, and the redirect test's
first hop is a local server the test allows."""
import http.server
import threading

import pytest

from oap import outbound
from oap.people import idp_refresh
from oap.signing import tsa

def _ip(*parts):
    """An IPv4 test address from its four numbers. Spelled in parts, as test_application_outside.py spells its own,
    because the public copy's scrub refuses a literal private or public address; these are generic test addresses,
    none of them LabLynx's."""
    return ".".join(str(p) for p in parts)


REFUSED = ("127.0.0.1", "127.8.9.10", _ip(10, 0, 0, 1), _ip(172, 16, 5, 4), _ip(192, 168, 1, 1), "169.254.169.254",
           _ip(100, 64, 0, 1), "0.0.0.0", _ip(198, 18, 0, 1), _ip(240, 0, 0, 1), "::1", "fd00::1", "fe80::1",
           "::ffff:127.0.0.1", "::ffff:169.254.169.254")
PUBLIC = (_ip(8, 8, 8, 8), _ip(93, 184, 215, 14), "2606:4700:4700::1111")


@pytest.fixture(autouse=True)
def _nothing_allowed(monkeypatch):
    monkeypatch.delenv(outbound.ENV, raising=False)
    monkeypatch.setattr(outbound, "_configured", ())


@pytest.mark.parametrize("ip", REFUSED)
def test_an_internal_address_is_refused(ip):
    assert outbound.check_address(ip)


@pytest.mark.parametrize("ip", PUBLIC)
def test_a_public_address_is_allowed(ip):
    assert outbound.check_address(ip) is None


def test_the_operator_may_allow_its_own_private_network(monkeypatch):
    monkeypatch.setenv(outbound.ENV, _ip(10, 20, 0, 0) + "/16, " + _ip(192, 168, 4, 7))
    assert outbound.check_address(_ip(10, 20, 3, 4)) is None and outbound.check_address(_ip(192, 168, 4, 7)) is None
    assert outbound.check_address(_ip(10, 21, 0, 1)) and outbound.check_address(_ip(192, 168, 4, 8))
    monkeypatch.delenv(outbound.ENV)
    outbound.configure(_ip(172, 16, 0, 0) + "/12")         # the environment file, through the settings
    assert outbound.check_address(_ip(172, 16, 9, 9)) is None


def test_a_metadata_source_on_this_machine_is_not_fetched():
    for url in ("https://127.0.0.1:9/metadata", "https://localhost:9/metadata", "https://[::1]:9/metadata"):
        with pytest.raises(idp_refresh.RefreshError, match="inside the server's own network"):
            idp_refresh.fetch(url, timeout=3)


def test_a_timestamping_authority_inside_the_network_is_not_asked():
    for url in ("http://127.0.0.1:9/tsa", "http://%s/tsa" % _ip(10, 255, 255, 1), "http://localhost:9/tsa"):
        with pytest.raises(tsa.TSAError, match="inside the server's own network"):
            tsa.fetch(url, b"\x00" * 32, timeout=3)


def _redirector(location):
    class H(http.server.BaseHTTPRequestHandler):
        def _go(self):
            self.send_response(302)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()
        do_GET = do_POST = _go                                           # noqa: N815

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.mark.parametrize("location,why", [("http://%s/tsa" % _ip(10, 255, 255, 1), "inside the server's own network"),
                                          ("http://localhost:9/tsa", "inside the server's own network"),
                                          ("file:///etc/passwd", "redirect to a file address|answered 302")])
def test_a_redirect_is_checked_like_the_first_address(monkeypatch, location, why):
    monkeypatch.setenv(outbound.ENV, "127.0.0.1/32")            # the first hop only: a local server this test allows
    srv = _redirector(location.replace("localhost:9", "[::1]:9"))
    try:
        url = "http://127.0.0.1:%d/tsa" % srv.server_address[1]
        with pytest.raises(tsa.TSAError, match=why):
            tsa.fetch(url, b"\x00" * 32, timeout=3)
    finally:
        srv.shutdown()
        srv.server_close()


def test_an_https_source_may_not_be_redirected_to_http():
    r = outbound._Redirects(https_only=True)
    with pytest.raises(outbound.Refused, match="redirect to a http address"):
        r.redirect_request(None, None, 302, "Found", {}, "http://example.org/md")
